"""The report window. All text from files is shown as plain text."""

import faulthandler
import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import session, tracker

WARNING = "Not security reviewed. Do not rely on it to protect your computer."
_COLOURS = {"high": "#d1242f", "medium": "#b35900", "low": "#6e7781"}
_WIDTH = 720
_LIMIT = 600
_SLOW = 60  # seconds before a check records where it is busy


def _text(value):
    """Keep very long or unusual text from breaking the layout."""
    value = "".join(c if ord(c) <= 0xFFFF else "?" for c in str(value))
    return value if len(value) <= _LIMIT else value[:_LIMIT] + "..."


class Window:
    def __init__(self, root, env):
        self.root, self.env = root, env
        self.data, self.busy, self.buttons = None, False, []
        # Made once and kept: Python may free a discarded Tk variable on the
        # checking thread, and Tk then ends the whole program.
        self.choices = {}
        root.title("AI Setup Check")
        root.geometry(f"{_WIDTH + 60}x680")
        root.minsize(480, 360)

        top = ttk.Frame(root, padding=(16, 12))
        top.pack(fill="x")
        ttk.Label(top, text=WARNING, foreground=_COLOURS["high"], wraplength=_WIDTH).pack(anchor="w")
        row = ttk.Frame(top)
        row.pack(fill="x", pady=(8, 0))
        self.status = ttk.Label(row, font=("TkDefaultFont", 14, "bold"), wraplength=_WIDTH)
        self.status.pack(anchor="w")
        row = ttk.Frame(top)
        row.pack(fill="x", pady=(6, 0))
        self.again = ttk.Button(row, text="Check again", command=self.check)
        self.again.pack(side="left")
        self.to_questions = ttk.Button(row, text="Checklist", command=self.show_questions)
        self.to_questions.pack(side="left", padx=(8, 0))
        self.save = ttk.Button(row, text="Save report", command=self.save_report)
        self.save.pack(side="left", padx=(8, 0))
        self.questions = None
        self.message = ttk.Label(top, wraplength=_WIDTH)
        self.message.pack(anchor="w")
        self.setup = ttk.Frame(top)
        self.setup.pack(anchor="w")
        self.setup_buttons = []

        holder = ttk.Frame(root)
        holder.pack(fill="both", expand=True)
        background = ttk.Style(root).lookup("TFrame", "background") or root.cget("background")
        self.canvas = tk.Canvas(holder, highlightthickness=0, background=background)
        bar = ttk.Scrollbar(holder, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.body = ttk.Frame(self.canvas, padding=(16, 0, 16, 16))
        self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.body.bind("<Configure>", lambda _: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        root.bind_all("<MouseWheel>", self._wheel)
        root.bind_all("<Button-4>", lambda _: self.canvas.yview_scroll(-3, "units"))
        root.bind_all("<Button-5>", lambda _: self.canvas.yview_scroll(3, "units"))

    def show_questions(self):
        if self.questions is None or not self.questions.winfo_exists():
            return
        self.root.update_idletasks()
        self.canvas.yview_moveto(self.questions.winfo_y() / max(self.body.winfo_height(), 1))

    def _wheel(self, event):
        steps = -event.delta if sys.platform == "darwin" else -event.delta // 40
        self.canvas.yview_scroll(int(steps), "units")

    # Work runs off the window's thread so it stays responsive -----------------

    def _background(self, work, done):
        if self.busy:
            return
        self.busy = True
        for button in [self.again, self.save, *self.setup_buttons, *self.buttons]:
            button.state(["disabled"])
        box = {}

        def run():
            try:
                box["value"] = work()
            except Exception as error:  # shown to the person, never silent
                box["error"] = error

        worker = threading.Thread(target=run, daemon=True)
        worker.start()

        def wait():
            if worker.is_alive():
                self.root.after(50, wait)
                return
            self.busy = False
            for button in [self.again, self.save, *self.setup_buttons, *self.buttons]:
                if button.winfo_exists():
                    button.state(["!disabled"])
            done(box.get("value"), box.get("error"))

        self.root.after(50, wait)

    def check(self, note=""):
        self.status.configure(text="Checking...")
        self.message.configure(text=note)
        record = None if self.busy else self._watch()

        def done(data, error):
            self._unwatch(record)
            if error:
                # Old results would look current, so remove them.
                self.data = None
                self.render()
                self.status.configure(text=session.problem(error))
                return
            self.data = data
            self.render()
            self.render_setup(data["setup"])

        self._background(lambda: session.run_check(self.env), done)

    def _watch(self):
        """If a check hangs, stuck.txt says which lines of this program are running."""
        try:
            folder = tracker.state_dir(self.env)
            os.makedirs(folder, mode=0o700, exist_ok=True)
            record = open(os.path.join(folder, "stuck.txt"), "w", encoding="utf-8")
        except OSError:
            return None
        faulthandler.dump_traceback_later(_SLOW, repeat=True, file=record)
        return record

    def _unwatch(self, record):
        if record is None:
            return
        faulthandler.cancel_dump_traceback_later()
        record.close()
        try:
            os.remove(record.name)
        except OSError:
            pass

    def save_report(self):
        if self.data is None:
            self.message.configure(text="There are no results to save yet.")
            return
        path = filedialog.asksaveasfilename(
            parent=self.root, title="Save report", initialfile="AI Setup Check report.txt",
            defaultextension=".txt", filetypes=[("Text file", "*.txt")],
        )
        if not path:
            return
        try:
            session.save_report(self.env, self.data, path)
        except OSError:
            self.message.configure(text="The report could not be saved there. Try another folder.")
            return
        self.message.configure(text="Report saved. It lists your settings, so share it only with someone you trust.")

    def mark(self, references, expected):
        def done(note, error):
            self.check(session.problem(error) if error else note)

        self._background(lambda: session.set_expected(self.env, references, expected), done)

    # Install and uninstall ---------------------------------------------------

    def render_setup(self, actions):
        for child in self.setup.winfo_children():
            child.destroy()
        self.setup_buttons = []
        for action, text in actions:
            button = ttk.Button(self.setup, text=text, command=lambda a=action: self.set_up(a))
            button.pack(side="left", padx=(0, 8))
            self.setup_buttons.append(button)

    def set_up(self, action):
        if action == "uninstall" and not messagebox.askyesno(
            "Uninstall", "Remove the hourly check, the saved record and the program?"
        ):
            return

        def done(_, error):
            if error:
                messagebox.showerror("AI Setup Check", session.problem(error))
            elif action == "uninstall":
                messagebox.showinfo("AI Setup Check", "AI Setup Check has been removed.")
                self.root.destroy()  # a later check would save data again
                return
            self.check("" if error else "Installed. It now checks every hour.")

        self._background(lambda: session.set_up(self.env, action), done)

    # Layout ------------------------------------------------------------------

    def _label(self, parent, text, **options):
        label = ttk.Label(parent, text=_text(text), wraplength=_WIDTH - 40, justify="left", **options)
        label.pack(anchor="w")
        return label

    def _heading(self, text):
        label = self._label(self.body, text, font=("TkDefaultFont", 13, "bold"))
        label.pack_configure(pady=(16, 4))
        return label

    def _button(self, parent, text, command):
        button = ttk.Button(parent, text=text, command=command)
        button.pack(anchor="w", pady=(6, 0))
        self.buttons.append(button)

    def _card(self, finding):
        card = ttk.Frame(self.body, padding=10, borderwidth=1, relief="solid")
        card.pack(fill="x", pady=4)
        tag = finding["severity"].upper()
        if finding["new_since_last_check"] and not self.data["first_check"]:
            tag += "  -  NEW SINCE LAST CHECK"
        self._label(card, tag, foreground=_COLOURS[finding["severity"]], font=("TkDefaultFont", 9, "bold"))
        self._label(card, finding["item"], font=("TkDefaultFont", 11, "bold"))
        self._label(card, finding["detail"])
        self._label(card, "Why it matters: " + finding["why"])
        self._label(card, "What to do: " + finding["action"])
        self._label(card, "Where: " + finding["location"], foreground=_COLOURS["low"])
        references = finding["references"]
        self._button(card, "Mark as expected", lambda: self.mark(references, True))

    def render(self):
        for child in self.body.winfo_children():
            child.destroy()
        self.buttons = []
        data = self.data
        if data is None:
            return
        self.status.configure(text=session.headline(data))
        self._label(self.body, data["automatic"], foreground=_COLOURS["low"])
        if data["first_check"]:
            self._label(self.body, "This first check is the starting point. Later checks report what is new or changed.")
        if data["could_not_check"]:
            self._heading("Could not be checked")
            self._label(self.body, "There may be problems in these. Ask your trainer.", foreground=_COLOURS["medium"])
            for entry in data["could_not_check"]:
                self._label(self.body, f"- {entry['what']}: {entry['reason']}")
            if data["findings"]:
                self._heading("To look at")
        for finding in data["findings"]:
            self._card(finding)

        if data["marked_expected"]:
            self._heading("Marked as expected")
            self._label(self.body, "These come back if the item changes.")
            for finding in data["marked_expected"]:
                row = ttk.Frame(self.body, padding=(0, 6))
                row.pack(fill="x")
                self._label(row, f"{finding['item']}: {finding['detail']}")
                references = finding["references"]
                self._button(row, "Undo", lambda r=references: self.mark(r, False))

        self._heading("Not checked (this does not mean safe)")
        for entry in data["not_checked"]:
            self._label(self.body, f"- {entry['what']}: {entry['reason']}")

        self.questions = self._heading("Ask yourself")
        answers = session.load_answers(self.env)
        for number, question in enumerate(data["checklist"], 1):
            row = ttk.Frame(self.body, padding=(0, 4))
            row.pack(fill="x")
            self._label(row, f"{number}. {question}")
            choice = self.choices.get(number) or self.choices.setdefault(number, tk.StringVar(self.root))
            choice.set(answers.get(number, ""))
            buttons = ttk.Frame(row)
            buttons.pack(anchor="w")
            for value in session.ANSWERS:
                ttk.Radiobutton(
                    buttons, text=value.title(), value=value, variable=choice,
                    command=lambda n=number, c=choice: self._answer(n, c.get()),
                ).pack(side="left", padx=(16, 0))

    def _answer(self, number, answer):
        try:
            session.save_answer(self.env, number, answer)
        except OSError:
            self.message.configure(text="Your answer could not be saved.")


def _report_and_close(window, path):
    """For the build test: save the headline once the first check is shown."""
    if window.busy:
        window.root.after(200, _report_and_close, window, path)
        return
    window.root.update()
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(window.status.cget("text"))
    window.root.destroy()


def show(env, selftest=None):
    if sys.platform == "win32":
        import ctypes

        try:  # sharp text on high-resolution screens
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    window = Window(root, env)
    window.check()
    if selftest:
        root.after(200, _report_and_close, window, selftest)
    root.mainloop()
