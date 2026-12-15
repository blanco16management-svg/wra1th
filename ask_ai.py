"""Copying a scan for an AI, and the library of prompts."""
from __future__ import annotations

import threading

import system
import tui
from readers import pack
from tui import Action, ActionScreen, Body, Col, Flow, ListScreen, Menu, Screen, Step, T, accent, b, chrome, confirm, faint, fit, item, move_to_trash, muted, section


def size_of(app):
    s = app.state.get("size")
    return s if s in pack.SIZES else "claude"


def tokens(letters):
    n = letters / 3.2
    return f"{n / 1e6:.1f} million" if n > 1e6 else f"{max(1, round(n / 1000)) * 1000:,}"


def put(app, data, about, prompt=""):
    text, kept, total = pack.text(data, size_of(app), about, prompt)
    if not tui.copy_text(text):
        return app.toast("Couldn't copy it. Use SAVE AS SPREADSHEETS instead", "err")
    app.toast(("Prompt and data copied" if prompt else "Copied") + (", everything is in it" if kept == total else f": the {kept:,} events that matter most") + ". Paste it into a new chat")


class CopyScreen(Screen):
    """Pick the AI and the question. One click copies both."""

    def __init__(self, app, result, about):
        super().__init__(app)
        self.data, self.about, self.info, self.busy = pack.of(result), about, {}, set()
        self.name = about.get("name") or result.title
        rows = [item("", "", "ONLY THE DATA", "", text="")] + [item(p["id"], "", p["name"], p["about"], text=p["text"]) for p in pack.prompts() if p["text"]]
        self.menu = Menu([rows[0], section("WITH A QUESTION")] + rows[1:], on_pick=self.pick)

    def measure(self, size):
        if size not in self.info and size not in self.busy:
            self.busy.add(size)

            def work():
                text, kept, total = pack.text(self.data, size, self.about)
                self.info[size], self.app.dirty = (kept, total, len(text)), True
            threading.Thread(target=work, daemon=True).start()

    def pick(self, it):
        put(self.app, self.data, self.about, it["text"])

    def set(self, size):
        self.app.state.set("size", size)
        self.app.dirty = True

    def render(self, w, h):
        body, now = Body(self.app), size_of(self.app)
        self.measure(now)
        line, x = "   " + muted("For  "), 8
        for k, (name, _) in pack.SIZES.items():
            chip = f" {name} "
            self.app.hit(body.top, x, x + len(chip), lambda k=k: self.set(k))
            line += (tui.bg(T.sel) + b(chip) + tui.BG_OFF if k == now else muted(chip)) + " "
            x += len(chip) + 1
        body.add(line + faint("  tab changes it"))
        got = self.info.get(now)
        body.add("   " + muted("Counting…" if not got else f"All {got[1]:,} events fit, about {tokens(got[2])} tokens." if got[0] == got[1] and now != "all" else f"Every event, about {tokens(got[2])} tokens." + (" Most chats won't take that much: save it as spreadsheets instead." if got[2] > 6e5 else "") if now == "all"
                               else f"Takes the {got[0]:,} most important of {got[1]:,} events, about {tokens(got[2])} tokens, and says what was left out."))
        body.add()
        self.menu.render(body, w, h - 6 - len(body) - 2)
        body.add()
        body.add("   " + faint(fit("A scan holds private things. Only give it to an AI you trust with them.", w - 6, pad=False)))
        return chrome(self.app, w, h, [self.name, "COPY FOR AI"], body, [("↑↓", "move"), ("enter", "copy"), ("tab", "other AI"), ("←", "back")])

    def key(self, k):
        if k == "tab":
            sizes = list(pack.SIZES)
            self.set(sizes[(sizes.index(size_of(self.app)) + 1) % len(sizes)])
        elif k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


# ═══════════════════════════════════════ the library ═══════════════════════════════════════

def open_editor(path):
    """The plain text editor every computer has."""
    return tui.run_detached(["notepad", str(path)] if system.WINDOWS else ["open", "-e", str(path)])


class Prompts(ListScreen):
    NEW = {"id": "+new", "name": "+ Add your own", "about": "", "text": ""}

    def __init__(self, app):
        super().__init__(app, ["AI PROMPTS"], [Col("PROMPT", lambda p: accent(p["name"]) if p is self.NEW else (accent("★ ") if p.get("own") else "") + p["name"], 38), Col("WHAT IT DOES", lambda p: muted(p["about"])), Col("LENGTH", lambda p: muted(f"{len(p['text'].split()):,} words") if p["text"] else "", 17, ">")],
                         lambda: pack.prompts() + [self.NEW], ident=lambda p: p["id"], on_open=self.go, side=self.go,
                         summary=lambda _: [muted("Questions to ask an AI about a scan. Pick one to copy it, alone or together with a scan.")])

    def go(self, p):
        if p is self.NEW:
            self.add()
            return
        app = self.app

        def with_scan(_):
            from scanning import OpenList, Work, read_scan

            def picked(path):
                def job(step):
                    about, _, first = read_scan(path, step)
                    step(0.6, "Picking what matters…")
                    return pack.of(first), about
                app.push(Work(app, ["AI PROMPTS"], "READING THE SCAN", job, lambda got: (app.pop_to(self), put(app, *got, p["text"]))))
            app.push(OpenList(app, picked))

        def drop(_):
            app.push(confirm(app, "AI prompts", f"Move “{p['name']}” to the {'Recycle Bin' if system.WINDOWS else 'Trash'}?", lambda: (move_to_trash([pack.OWN / f"{p['name']}.txt"]), app.pop_to(self), self.reload()), default=False))
        acts = [Action("", "COPY THE PROMPT", lambda _: app.toast("Copied" if tui.copy_text(p["text"]) else "Couldn't copy it"), ""),
                Action("", "COPY IT TOGETHER WITH A SCAN", with_scan, f"sized for {pack.SIZES[size_of(app)][0]}"),
                Action("", "READ IT", lambda _: app.push(tui.Pager(app, ["AI PROMPTS", p["name"]], lambda w: [x for ln in p["text"].splitlines() for x in (tui.wrap(ln, min(w, 100)) or [""])])))] if p["text"] else []
        if p.get("own"):
            acts += [Action("", "EDIT", lambda _: (open_editor(pack.OWN / f"{p['name']}.txt"), app.toast("Save the file when you're done, then press ctrl-r here", "info")) and None, "in your text editor"), Action("", "REMOVE", drop, danger=True)]
        app.push(ActionScreen(app, ["AI PROMPTS", p["name"]], [b(p["name"]), muted(p["about"])], acts, parent=self, it=p))

    def add(self):
        app = self.app
        found = tui.paste_text().strip()
        first = " ".join(found.split())[:60]

        def done(flow, a):
            app.pop()
            path = pack.add_prompt(a["name"], found if a["how"] == "paste" else "")
            if a["how"] == "write":
                open_editor(path)
                app.toast("Write it, save the file, then press ctrl-r here", "info")
            else:
                app.toast(f"“{path.stem}” is in your library")
            self.reload()
        app.push(Flow(app, "Your own prompt", [
            Step("text", "name", "What do you want to call it?", placeholder="a short name", validate=lambda v, _: None if v else "Give it a name"),
            Step("select", "how", "Where's the text?", options=([("paste", "Use what I copied", f"“{first}…”")] if found else []) + [("write", "Write it now", "opens your text editor")])], done, ["AI PROMPTS", "NEW"]))
