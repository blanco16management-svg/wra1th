"""Docker without remembering commands: see what runs, start, stop, read logs, open a shell, clean up."""
from __future__ import annotations

import json
import os
import re
import subprocess
import webbrowser
from pathlib import Path

import terminals
import tui
from system import WINDOWS
from tui import Action, Col, DashScreen, Flow, ListScreen, RunScreen, Step, T, accent, b, bad, c, confirm, faint, muted, plural

NAME_OK = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
IMAGE_OK = re.compile(r"[a-z0-9][\w./:@-]*$", re.I)


def exe():
    return tui.which("docker")


def rows(*args, timeout=20):
    """Docker's own answer, one JSON object per line. Raises with Docker's words when it doesn't work."""
    r = subprocess.run([exe(), *args, "--format", "{{json .}}"], capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    if r.returncode:
        raise RuntimeError(plain(r.stderr))
    return [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]


def plain(text):
    text = (text or "").strip().splitlines()
    last = text[-1] if text else "Docker didn't answer"
    return "Docker isn't running" if re.search(r"(?i)cannot connect|failed to connect|daemon running|is the docker daemon|docker_engine", last) else re.sub(r"^Error( response from daemon)?: ", "", last)


def engine():
    """(state, version or reason). state: missing, off or on"""
    if not exe():
        return "missing", ""
    try:
        r = subprocess.run([exe(), "version", "--format", "{{.Server.Version}}"], capture_output=True, encoding="utf-8", errors="replace", timeout=8)
    except subprocess.TimeoutExpired:
        return "off", "Docker doesn't answer"
    return ("on", r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else ("off", plain(r.stderr))


def starter():
    """(what starts the engine on this computer, the command, the command that stops it)"""
    if WINDOWS:
        app = Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "Docker" / "Docker" / "Docker Desktop.exe"
        return ("Docker Desktop", [str(app)], None) if app.is_file() else None
    ctx = tui.run([exe(), "context", "show"]).strip() if exe() else ""
    colima = tui.which("colima")
    if colima and (ctx == "colima" or not tui.app_installed("Docker") and not tui.app_installed("OrbStack")):
        return "Colima", [colima, "start"], [colima, "stop"]
    for name in ("OrbStack", "Docker"):
        if tui.app_installed(name):
            return name if name == "OrbStack" else "Docker Desktop", ["open", "-a", name], ["osascript", "-e", f'quit app "{name}"']
    return None


def ports(c_):
    """Ports you can open in a browser on this computer."""
    return list(dict.fromkeys(int(x) for x in re.findall(r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]):(\d+)->\d+/tcp", c_.get("Ports", ""))))


def label(c_, key):
    return next((x.split("=", 1)[1] for x in c_.get("Labels", "").split(",") if x.startswith(key + "=")), "")


class DockerScreen(DashScreen):
    """The front door: is the engine on, what is running, and where to go."""

    def __init__(self, app):
        self.state, self.why, self.n = "", "", {}
        super().__init__(app, ["DOCKER"], self.look, refresh=6, actions=self.acts, loading="Asking Docker…")

    def look(self, w):
        was = (self.state, tuple(self.n.items()))
        self.state, self.why = engine()
        if self.state == "on":
            cs, im = rows("ps", "-a"), rows("images")
            vol = rows("volume", "ls")
            self.n = {"run": sum(x["State"] == "running" for x in cs), "all": len(cs), "images": len(im), "volumes": len(vol), "projects": len({label(x, "com.docker.compose.project") for x in cs} - {""})}
        else:
            self.n = {}
        if was != (self.state, tuple(self.n.items())):
            self.rebuild_menu()
        if self.state == "missing":
            return [bad("Docker isn't installed on this computer"), "", muted("Get it from docker.com" + ("" if WINDOWS else ", or type: brew install colima docker")) + muted(", then come back here.")]
        if self.state == "off":
            s = starter()
            return [c("○ ", T.yellow) + b("Docker is off"), "", muted(f"Turn it on below. It uses {s[0]} on this computer." if s else "Start your Docker app, then come back here.")]
        return [c("● ", T.accent) + b("Docker is on") + muted(f"   version {self.why}"), "",
                f"{b(str(self.n['run']))} {muted('running')}    {b(str(self.n['all'] - self.n['run']))} {muted('stopped')}    {b(str(self.n['images']))} {muted('images')}    {b(str(self.n['volumes']))} {muted('volumes')}"]

    def acts(self):
        app, s = self.app, starter() if self.state in ("on", "off") else None
        if self.state == "off" and s:
            def go(_):
                if s[0] == "Colima":
                    app.push(RunScreen(app, ["DOCKER", "STARTING"], s[1], summary=lambda out, done: [b("Starting the engine"), muted("The first time takes a few minutes, after that about half a minute.")], on_done=lambda code: (app.pop(), app.toast("Docker is on")) if code == 0 else None))
                else:
                    tui.run_detached(s[1])
                    app.toast(f"{s[0]} is starting, give it a minute", "info")
            return [Action("", "TURN DOCKER ON", go, f"starts {s[0]}")]
        if self.state != "on":
            return []
        n = self.n
        out = [Action("", "CONTAINERS", lambda _: app.push(Containers(app)), f"{n['run']} running, {n['all'] - n['run']} stopped"),
               Action("", "PROJECTS", lambda _: app.push(Projects(app)), f"{plural(n['projects'], 'group')} of containers that belong together") if n["projects"] else None,
               Action("", "IMAGES", lambda _: app.push(Images(app)), f"{n['images']} on this computer, or get a new one"),
               Action("", "VOLUMES", lambda _: app.push(Volumes(app)), f"{n['volumes']}, where containers keep their data"),
               Action("", "CLEAN UP", lambda _: app.push(clean_screen(app)), "see what takes space and free it")]
        if s and s[2]:
            def off(_):
                app.push(confirm(app, "Docker", f"Turn Docker off?   {plural(n['run'], 'container')} will stop" if n["run"] else "Turn Docker off?", lambda: app.push(RunScreen(app, ["DOCKER", "STOPPING"], s[2], on_done=lambda code: (app.pop(), app.toast("Docker is off")) if code == 0 else None))))
            out.append(Action("", "TURN DOCKER OFF", off, "frees the memory it uses"))
        return out

    def on_show(self):
        self.reload()


def act(screen, words, *args, timeout=60):
    """Run one Docker command in the background and say how it went."""
    import threading

    def work():
        try:
            r = subprocess.run([exe(), *args], capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
            screen.app.toast(words if r.returncode == 0 else plain(r.stderr), "ok" if r.returncode == 0 else "err")
        except (OSError, subprocess.TimeoutExpired):
            screen.app.toast("That took too long", "err")
        screen.reload()
    screen.app.toast("Working on it…", "info")
    threading.Thread(target=work, daemon=True).start()


class Containers(ListScreen):
    def __init__(self, app, project=None):
        self.project, self.stats, self.first = project, {}, True
        dot = {"running": lambda: c("●", T.accent), "paused": lambda: c("●", T.yellow)}
        super().__init__(app, ["DOCKER", project.upper() if project else "CONTAINERS"], [
            Col("NAME", lambda x: dot.get(x["State"], lambda: faint("○"))() + " " + x["Names"]), Col("IMAGE", lambda x: muted(x["Image"]), 26), Col("STATE", lambda x: muted(x["Status"]), 22),
            Col("OPENS AT", lambda x: " ".join(f":{p}" for p in ports(x)[:3]), 14), Col("CPU", lambda x: muted(self.stats.get(x["ID"], ("", ""))[0]), 7, ">"), Col("MEMORY", lambda x: muted(self.stats.get(x["ID"], ("", ""))[1]), 13, ">")],
            self.get, ident=lambda x: x["ID"], refresh=4, side=self.manage, on_open=self.manage, empty="No containers yet. Start one from IMAGES.", loading="Asking Docker…")

    def get(self):
        if not self.first:
            try:
                self.stats = {x["ID"][:12]: (x["CPUPerc"], x["MemUsage"].split(" / ")[0]) for x in rows("stats", "--no-stream")}
            except (RuntimeError, OSError, subprocess.TimeoutExpired, KeyError):
                self.stats = {}
        else:
            self.refresh = 0.2
        got = rows("ps", "-a")
        if not self.first:
            self.refresh = 4
        self.first = False
        if self.project:
            got = [x for x in got if label(x, "com.docker.compose.project") == self.project]
        return sorted(got, key=lambda x: (x["State"] != "running", x["Names"].lower()))

    def manage(self, x):
        app, name, on = self.app, x["Names"], x["State"] == "running"
        do = lambda words, *args: lambda _: (act(self, words, *args), "pop")[1]

        def shell(_):
            good, why = terminals.launch(f"docker exec -it {name} sh -c \"command -v bash >/dev/null && exec bash || exec sh\"", f"Inside {name}")
            app.toast("Opened in a new window" if good else why, "ok" if good else "err")

        def logs(_):
            app.push(RunScreen(app, ["DOCKER", name, "LOG"], [exe(), "logs", "--tail", "300", *(["-f"] if on else []), name]))

        def details(_):
            app.push(tui.Pager(app, ["DOCKER", name, "DETAILS"], lambda w: tui.run([exe(), "inspect", name]).splitlines()))

        def drop(_):
            app.push(confirm(app, "Docker", f"Delete the container “{name}”?", lambda: (app.pop_to(self), act(self, f"{name} is deleted", "rm", "-f", name)), default=False, note="What's saved in a volume stays. Everything else inside this container is gone for good."))
        card = [b(name) + muted(f"   {x['Status']}"), muted(f"made from {x['Image']}" + (f"  ·  {x['Ports']}" if x["Ports"] else ""))]
        acts = [Action("", f"OPEN LOCALHOST:{p}", lambda _, p=p: webbrowser.open(f"http://localhost:{p}") and None, "in your browser") for p in ports(x)[:4]] if on else []
        acts += [Action("", "STOP", do(f"{name} stopped", "stop", name)), Action("", "RESTART", do(f"{name} restarted", "restart", name)), Action("", "OPEN A SHELL INSIDE", shell, "in a fresh terminal window")] if on else [Action("", "START", do(f"{name} started", "start", name))]
        acts += [Action("", "READ THE LOG", logs, "live" if on else ""), Action("", "ALL DETAILS", details), Action("", "DELETE", drop, danger=True)]
        app.push(tui.ActionScreen(app, ["DOCKER", name], card, acts, parent=self, it=x))


class Projects(ListScreen):
    def __init__(self, app):
        super().__init__(app, ["DOCKER", "PROJECTS"], [Col("PROJECT", lambda x: b(x["name"])), Col("RUNNING", lambda x: muted(f"{x['on']} of {x['all']}"), 12), Col("FOLDER", lambda x: muted(tui.short(x["folder"])), 50)],
                         self.get, ident=lambda x: x["name"], on_open=self.manage, side=self.manage, refresh=5, empty="No projects. They appear when you start something with docker compose.")

    def get(self):
        out = {}
        for x in rows("ps", "-a"):
            name = label(x, "com.docker.compose.project")
            if name:
                p = out.setdefault(name, {"name": name, "on": 0, "all": 0, "folder": label(x, "com.docker.compose.project.working_dir")})
                p["all"] += 1
                p["on"] += x["State"] == "running"
        return sorted(out.values(), key=lambda p: p["name"])

    def manage(self, p):
        app, name = self.app, p["name"]
        ids = lambda: [x["Names"] for x in rows("ps", "-a") if label(x, "com.docker.compose.project") == name]
        app.push(tui.ActionScreen(app, ["DOCKER", name], [b(name), muted(tui.short(p["folder"]))], [
            Action("", "SEE ITS CONTAINERS", lambda _: app.push(Containers(app, name))), Action("", "START ALL", lambda _: (act(self, f"{name} started", "start", *ids()), "pop")[1]),
            Action("", "STOP ALL", lambda _: (act(self, f"{name} stopped", "stop", *ids()), "pop")[1]), Action("", "RESTART ALL", lambda _: (act(self, f"{name} restarted", "restart", *ids()), "pop")[1])], parent=self, it=p))


class Images(ListScreen):
    GET = {"ID": "+get", "Repository": "", "Tag": "", "Size": "", "CreatedSince": ""}

    def __init__(self, app):
        name = lambda x: accent("+ Get an image") if x is self.GET else (x["Repository"] if x["Repository"] != "<none>" else muted("without a name")) + muted("" if x["Tag"] in ("latest", "<none>") else ":" + x["Tag"])
        super().__init__(app, ["DOCKER", "IMAGES"], [Col("IMAGE", name), Col("SIZE", lambda x: muted(x["Size"]), 10, ">"), Col("MADE", lambda x: muted(x["CreatedSince"]), 18)],
                         lambda: [self.GET] + rows("images"), ident=lambda x: x["ID"] + x["Tag"] + x["Repository"], on_open=self.manage, side=self.manage, loading="Asking Docker…")

    def manage(self, x):
        app = self.app
        if x is self.GET:
            app.push(tui.ask(app, "Get an image", "Which one?", lambda v: app.push(RunScreen(app, ["DOCKER", "GETTING"], [exe(), "pull", v], on_done=lambda code: self.reload())), placeholder="nginx, postgres:17, python:3.13-slim", validate=lambda v, _: None if IMAGE_OK.match(v) else "That isn't the name of an image"))
            return
        ref = f"{x['Repository']}:{x['Tag']}" if "<none>" not in (x["Repository"], x["Tag"]) else x["ID"]

        def start(_):
            def done(flow, a):
                app.pop()
                args = (["--name", a["name"]] if a["name"] else []) + (["-p", f"127.0.0.1:{a['port']}"] if a["port"] else [])
                if a["how"] == "back":
                    app.pop_to(self)
                    act(self, f"{a['name'] or ref} is running", "run", "-d", *args, ref)
                else:
                    good, why = terminals.launch(" ".join(["docker", "run", "--rm", "-it", *args, ref]), f"Docker {ref}".replace("/", " "))
                    app.toast("Opened in a new window" if good else why, "ok" if good else "err")
            app.push(Flow(app, f"Start {ref}", [
                Step("text", "name", "Name (you can leave this empty)", placeholder="my-container", validate=lambda v, _: None if not v or NAME_OK.match(v) else "Use letters, numbers and dashes"),
                Step("text", "port", "Open a port? (you can leave this empty)", placeholder="8080:80", note="Your computer's port first, then the one inside. Only this computer can reach it.", validate=lambda v, _: None if not v or re.match(r"\d{1,5}:\d{1,5}$", v) else "Write it like 8080:80"),
                Step("select", "how", "How should it run?", options=[("back", "In the background", "keeps running until you stop it"), ("window", "In a fresh terminal window", "gone when you close it")])], done, ["DOCKER", "START"]))

        def drop(_):
            app.push(confirm(app, "Docker", f"Delete the image {ref}?", lambda: (app.pop_to(self), act(self, "Image deleted", "rmi", ref)), default=False, note="You can download it again later, if it still exists online."))
        app.push(tui.ActionScreen(app, ["DOCKER", ref], [b(ref), muted(f"{x['Size']}, made {x['CreatedSince']}")], [
            Action("", "START A CONTAINER FROM IT", start), Action("", "GET THE NEWEST VERSION", lambda _: app.push(RunScreen(app, ["DOCKER", "GETTING"], [exe(), "pull", ref])) and None), Action("", "DELETE", drop, danger=True)], parent=self, it=x))


class Volumes(ListScreen):
    def __init__(self, app):
        super().__init__(app, ["DOCKER", "VOLUMES"], [Col("VOLUME", lambda x: x["Name"]), Col("USED BY", lambda x: x["by"] or faint("nothing"), 40)], self.get, ident=lambda x: x["Name"], on_open=self.manage, side=self.manage, empty="No volumes.")

    def get(self):
        used = {}
        for x in rows("ps", "-a", "--no-trunc"):
            for m in x.get("Mounts", "").split(","):
                used.setdefault(m, []).append(x["Names"])
        return [{**v, "by": ", ".join(used.get(v["Name"], []))} for v in rows("volume", "ls")]

    def manage(self, x):
        app, name = self.app, x["Name"]
        if x["by"]:
            app.toast(f"In use by {x['by']}. Delete that first", "info")
            return
        app.push(confirm(app, "Docker", f"Delete the volume “{name}”?", lambda: act(self, "Volume deleted", "volume", "rm", name), default=False, note="The data in it is gone for good. This can't be undone."))


def clean_screen(app):
    def lines(w):
        out = [b("WHAT TAKES SPACE"), ""]
        for x in rows("system", "df", timeout=60):
            out.append(tui.fit({"Images": "Images", "Containers": "Containers", "Local Volumes": "Volumes", "Build Cache": "Build leftovers"}.get(x["Type"], x["Type"]), 18) + tui.rjust(x["Size"], 10) + muted(f"    {x['Reclaimable']} can be freed"))
        return out

    def job(title, note, *args):
        return lambda _: app.push(confirm(app, "Clean up", title, lambda: app.push(RunScreen(app, ["DOCKER", "CLEAN UP"], [exe(), *args, "-f"], on_done=lambda code: screen.reload())), note=note, default=False))
    screen = DashScreen(app, ["DOCKER", "CLEAN UP"], lines, actions=lambda: [
        Action("", "REMOVE STOPPED CONTAINERS", job("Remove every stopped container?", "Anything saved only inside them is gone. Volumes stay.", "container", "prune")),
        Action("", "REMOVE LEFTOVER IMAGES", job("Remove images without a name?", "These are old layers nothing uses.", "image", "prune")),
        Action("", "REMOVE ALL UNUSED IMAGES", job("Remove every image no container uses?", "They're downloaded again when you need them.", "image", "prune", "-a")),
        Action("", "REMOVE BUILD LEFTOVERS", job("Remove the build cache?", "The next build takes longer, nothing else changes.", "builder", "prune"))], loading="Adding it up, this can take a moment…")
    return screen
