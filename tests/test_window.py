import gc
import json
from pathlib import Path

import pytest

from aisetupcheck import session, tracker

from .conftest import SECRETS, build_risky, make_env, write


@pytest.fixture
def env(tmp_path):
    return build_risky(make_env(tmp_path))


def test_answers_are_saved(env):
    assert session.load_answers(env) == {}
    session.save_answer(env, 1, "yes")
    session.save_answer(env, 5, "no")
    session.save_answer(env, 2, "maybe")
    assert session.load_answers(env) == {1: "yes", 5: "no"}
    write(Path(tracker.state_dir(env)) / "checklist.json", "[")
    assert session.load_answers(env) == {}


def test_mark_and_undo(env):
    reference = session.run_check(env)["findings"][0]["reference"]
    assert session.set_expected(env, reference, True) == ""
    data = session.run_check(env)
    assert [f["reference"] for f in data["marked_expected"]] == [reference]
    assert session.set_expected(env, reference, False) == ""
    assert not session.run_check(env)["marked_expected"]
    assert "changed" in session.set_expected(env, "00000000", True)


def test_wording_never_claims_safety():
    assert "does not mean" in session.headline({"findings": [], "could_not_check": []})
    assert "safe" in session.problem(OSError("secret")) and "secret" not in session.problem(OSError("secret"))


# The window itself needs Tk and a display.

def texts(widget):
    found = []
    for child in widget.winfo_children():
        try:
            found.append(str(child.cget("text")))
        except Exception:
            pass
        found += texts(child)
    return found


def buttons(widget, label):
    found = []
    for child in widget.winfo_children():
        if child.winfo_class() in ("TButton", "TRadiobutton") and str(child.cget("text")) == label:
            found.append(child)
        found += buttons(child, label)
    return found


def settle(window):
    import time

    deadline = time.monotonic() + 20
    window.root.update()
    while window.busy:
        assert time.monotonic() < deadline
        time.sleep(0.02)
        window.root.update()


@pytest.fixture
def window(env):
    tk = pytest.importorskip("tkinter")
    from aisetupcheck.window import Window

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    view = Window(root, env)
    view.check()
    settle(view)
    yield view
    root.destroy()
    del view
    gc.collect()  # free this window's Tk objects here, not on a later test's thread


def test_window_shows_findings_and_no_secret(window):
    shown = "\n".join(texts(window.root))
    assert "things to look at" in shown and "Page Helper" in shown and "Not checked" in shown
    for label, value in SECRETS.items():
        assert value not in shown, label


def test_window_buttons(window):
    before = len(buttons(window.root, "Mark as expected"))
    buttons(window.root, "Mark as expected")[0].invoke()
    settle(window)
    assert len(buttons(window.root, "Mark as expected")) == before - 1
    buttons(window.root, "Undo")[0].invoke()
    settle(window)
    assert len(buttons(window.root, "Mark as expected")) == before
    buttons(window.root, "Yes")[0].invoke()
    assert session.load_answers(window.env) == {1: "yes"}


def test_window_reports_a_failed_check(window, monkeypatch):
    def fail(env):
        raise OSError("x")

    monkeypatch.setattr(session, "run_check", fail)
    window.check()
    settle(window)
    assert "could not be completed" in window.status.cget("text")
    assert not buttons(window.root, "Mark as expected")


def test_checklist_button_scrolls_to_the_questions(window):
    window.root.update()
    assert window.canvas.yview()[0] == 0
    window.to_questions.invoke()
    window.root.update()
    assert window.canvas.yview()[0] > 0.5


def test_install_buttons_only_in_packaged_program(window, monkeypatch):
    assert not window.setup_buttons
    monkeypatch.setattr(session.install, "packaged", lambda: True)
    monkeypatch.setattr(session.install, "is_installed", lambda env: False)
    window.check()
    settle(window)
    # A check has been saved, so it can be removed even without installing.
    assert [b.cget("text") for b in window.setup_buttons] == ["Install (checks every hour)", "Remove saved data"]


def test_redrawing_keeps_the_scroll_position(window):
    window.canvas.yview_moveto(0.5)
    window.root.update()
    before = window.canvas.yview()[0]
    window.render()
    window.root.update()
    assert before > 0 and abs(window.canvas.yview()[0] - before) < 0.02


def test_redrawing_reuses_the_checklist_variables(window):
    before = dict(window.choices)
    window.render()
    assert before and window.choices == before


def test_a_finished_check_leaves_no_stuck_record(window):
    assert not Path(tracker.state_dir(window.env), "stuck.txt").exists()


def test_save_report_writes_what_is_shown(window, tmp_path, monkeypatch):
    target = tmp_path / "report.txt"
    session.save_answer(window.env, 1, "yes")
    monkeypatch.setattr("aisetupcheck.window.filedialog.asksaveasfilename", lambda **_: str(target))
    window.save.invoke()
    content = target.read_text(encoding="utf-8")
    assert "Findings:" in content and "NOT CHECKED" in content and "Answer: yes" in content
    assert window.env.home not in content and "~" in content
    assert "python -m" not in content and "Reference:" not in content
    assert not any(secret in content for secret in SECRETS.values())
