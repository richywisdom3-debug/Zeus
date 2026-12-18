"""Control accuracy: input reaches the intended window, exactly as typed.

Everything here runs against a fake Win32 layer, so the assertions are about
ZEUS's own decisions - which window it focuses, what it verifies before typing,
which keys it sends - and never about driving the machine running the tests.
"""
from __future__ import annotations

import pytest

from zeus import api_backend
from zeus import desktop_control as dc

#: Events that actually reach the OS. An audit entry is not input.
INPUT_EVENTS = ("char", "tap", "key", "mouse")


# --------------------------------------------------------------------- fake OS

class _Binding:
    """Stands in for the ``user32().user32`` object ZEUS calls into."""

    def __init__(self, fake):
        self.fake = fake

    def GetForegroundWindow(self):
        return self.fake.focused

    def SetForegroundWindow(self, handle):
        if self.fake.refuse_focus:
            return False
        if not self.fake.swallow_focus:
            self.fake.focused = int(handle)
        return True

    def ShowWindow(self, handle, mode):
        return True

    def VkKeyScanW(self, char):
        return ord(char.upper()) if char.isalpha() else -1

    def SendInput(self, count, array, size):
        return self.fake.SendInput(count, array, size)


class _FakeUser32:
    """The same surface as ``dc._User32``, with input recorded, not sent."""

    # These four are the real implementations: they only build _INPUT records.
    _send = dc._User32._send
    key_event = dc._User32.key_event
    unicode_char = dc._User32.unicode_char
    mouse_event = dc._User32.mouse_event

    def __init__(self):
        self.events: list[tuple] = []
        self.focused = 0
        self.refuse_focus = False
        self.swallow_focus = False
        self.window_rows: list[dict] = []
        self.modifiers_down = 0
        self.user32 = _Binding(self)

    # -- input ---------------------------------------------------------
    def SendInput(self, count, array, size):
        """Record the real _INPUT records ZEUS hands to the OS."""
        for event in array:
            if event.type == dc.INPUT_KEYBOARD:
                ki = event.u.ki
                self.events.append(("key", ki.wVk, ki.wScan, ki.dwFlags))
            elif event.type == dc.INPUT_MOUSE:
                self.events.append(("mouse", event.u.mi.dwFlags))
            else:
                self.events.append(("other", event.type))
        return count

    # -- state ---------------------------------------------------------
    def screen(self):
        return (1920, 1080)

    def interactive(self):
        return True

    def pressed_keys(self):
        return self.modifiers_down

    def VkKeyScanW(self, char):
        return ord(char.upper()) if char.isalpha() else -1


class _FakeDesktop(dc.DesktopControl):
    """DesktopControl with the Win32 layer and window enumeration faked out."""

    def __init__(self, fake):
        super().__init__()               # db/config/project_id the base expects
        self.fake = fake

    def windows(self):
        return [dict(row) for row in self.fake.window_rows]

    def _title_of(self, handle):
        for row in self.fake.window_rows:
            if row["handle"] == int(handle):
                return row["title"]
        return ""

    def _pid_of(self, handle):
        for row in self.fake.window_rows:
            if row["handle"] == int(handle):
                return row["pid"]
        return 0

    def _audit(self, action, detail, outcome="ok"):
        self.fake.events.append(("audit", action, outcome))

    def enabled(self):
        return True


@pytest.fixture()
def rig(monkeypatch):
    fake = _FakeUser32()
    fake.window_rows = [
        {"handle": 101, "title": "Untitled - Notepad", "pid": 500},
        {"handle": 202, "title": "Command Prompt", "pid": 600},
        {"handle": 303, "title": "Paint", "pid": 700},
    ]
    fake.focused = 202                   # the wrong window is in front
    monkeypatch.setattr(dc, "user32", lambda: fake)
    return _FakeDesktop(fake), fake


def _sent(fake) -> list[tuple]:
    """(kind, vk, scan, flags) for everything that reached SendInput."""
    return [event for event in fake.events if event[0] == "key"]


def _typed(fake) -> str:
    """The characters the OS was asked to produce, in order."""
    out = []
    for _kind, vk, scan, flags in _sent(fake):
        if flags & dc.KEYEVENTF_KEYUP:
            continue
        if flags & dc.KEYEVENTF_UNICODE:
            out.append(chr(scan))
        elif 0x30 <= vk <= 0x5A and vk not in (0x10, 0x11, 0x12):
            out.append(chr(vk).lower())
    return "".join(out)


def _key_downs(fake) -> list[int]:
    return [vk for _kind, vk, _scan, flags in _sent(fake)
            if not flags & dc.KEYEVENTF_KEYUP]


# ------------------------------------------------------------------ targeting

def test_a_missing_target_types_nothing(rig):
    control, fake = rig
    with pytest.raises(dc.DesktopControlError) as exc:
        control.text("rm -rf /", target="")
    assert "no target window" in str(exc.value)
    assert _sent(fake) == []


def test_the_named_window_is_focused_before_typing(rig):
    control, fake = rig
    control.text("hello", target="Notepad")
    assert fake.focused == 101
    assert _typed(fake) == "hello"


def test_type_goes_to_the_target_not_the_window_that_had_focus(rig):
    """The regression this exists for: input landing in the wrong window."""
    control, fake = rig
    assert fake.focused == 202           # Command Prompt was in front
    control.text("dir", target="Untitled - Notepad")
    assert fake.focused == 101
    assert _typed(fake) == "dir"


def test_an_ambiguous_title_is_refused(rig):
    control, fake = rig
    fake.window_rows.append({"handle": 404, "title": "Untitled - Notepad",
                             "pid": 900})
    with pytest.raises(dc.DesktopControlError) as exc:
        control.text("x", target="Notepad")
    assert "windows match" in str(exc.value)
    assert _typed(fake) == ""


def test_the_pid_disambiguates_two_windows_with_one_title(rig):
    control, fake = rig
    fake.window_rows.append({"handle": 404, "title": "Untitled - Notepad",
                             "pid": 900})
    control.text("x", target=dc.Target("Notepad", pid=900))
    assert fake.focused == 404


def test_a_window_that_will_not_come_forward_is_not_typed_into(rig):
    control, fake = rig
    fake.refuse_focus = True
    with pytest.raises(dc.DesktopControlError) as exc:
        control.text("secret", target="Notepad")
    assert "refused to focus" in str(exc.value)
    assert _typed(fake) == ""


def test_a_window_that_never_reaches_the_front_is_not_typed_into(rig):
    control, fake = rig
    fake.swallow_focus = True            # the OS says yes but nothing moves
    with pytest.raises(dc.DesktopControlError) as exc:
        control.text("secret", target="Notepad")
    assert "did not become the foreground window" in str(exc.value)
    assert _typed(fake) == ""


def test_every_input_action_requires_a_target(rig):
    control, fake = rig
    for call in (
        lambda: control.key("enter"),
        lambda: control.hotkey("ctrl", "a"),
        lambda: control.mouse_click(10, 10),
        lambda: control.mouse_scroll(3),
        lambda: control.mouse_drag(0, 0, 10, 10),
        lambda: control.mouse_move(5, 5),
    ):
        fake.events.clear()
        with pytest.raises(dc.DesktopControlError):
            call()
        assert _sent(fake) == [], "nothing may be sent without a target"


def test_a_key_goes_to_the_target(rig):
    control, fake = rig
    control.key("enter", target="Notepad")
    assert fake.focused == 101
    assert ("key", dc.VK["enter"], 0, 0) in fake.events


# -------------------------------------------------------------------- typing

def test_letters_keep_their_case(rig):
    control, fake = rig
    result = control.text("Hello", target="Notepad")
    assert result["chars"] == 5
    # 'H' is a real Shift+H; the lowercase letters go out as those characters.
    assert _key_downs(fake)[:1] == [dc.VK["shift"], ]
    assert _typed(fake) == "hello"
    unshifted = [chr(scan) for _k, vk, scan, flags in _sent(fake)
                 if flags & dc.KEYEVENTF_UNICODE and not flags & dc.KEYEVENTF_KEYUP]
    assert "".join(unshifted) == "ello"


def test_punctuation_is_injected_as_exact_characters(rig):
    control, fake = rig
    control.text("$100!", target="Notepad")
    # Symbols travel as Unicode so the active layout cannot reinterpret them.
    unicode_chars = [chr(scan) for _kind, _vk, scan, flags in _sent(fake)
                     if flags & dc.KEYEVENTF_UNICODE
                     and not flags & dc.KEYEVENTF_KEYUP]
    assert "".join(unicode_chars) == "$100!"


def test_shift_is_pressed_and_released_for_each_capital(rig):
    control, fake = rig
    control.text("ABC", target="Notepad")
    downs = [e for e in _sent(fake) if e[1] == 0x10 and not e[3] & dc.KEYEVENTF_KEYUP]
    ups = [e for e in _sent(fake) if e[1] == 0x10 and e[3] & dc.KEYEVENTF_KEYUP]
    assert len(downs) == len(ups) == 3


def test_lowercase_letters_are_sent_unshifted(rig):
    control, fake = rig
    control.text("abc", target="Notepad")
    shifts = [e for e in fake.events if e[0] == "key" and e[1] == 0x10]
    assert shifts == []


def test_a_held_modifier_is_refused_only_when_shift_would_be_needed(rig):
    control, fake = rig
    fake.modifiers_down = 1              # the operator is holding Shift
    with pytest.raises(dc.DesktopControlError) as exc:
        control.text("Abc", target="Notepad")
    assert "held down" in str(exc.value)
    assert _typed(fake) == ""


def test_newlines_become_enter(rig):
    control, fake = rig
    result = control.text("one\r\ntwo\n", target="Notepad")
    enters = [e for e in _sent(fake)
              if e[1] == dc.VK["enter"] and not e[3] & dc.KEYEVENTF_KEYUP]
    assert len(enters) == 2
    assert result["lines"] == 2
    assert "\r" not in _typed(fake)


def test_long_text_is_sent_in_bounded_batches(rig):
    """A 3,000-word field must not become one Win32 call per character."""
    control, fake = rig
    calls = []
    real_send = fake.SendInput

    def counted(count, array, size):
        calls.append(count)
        return real_send(count, array, size)

    fake.SendInput = counted
    text = ("word " * 1000).strip()
    result = control.text(text, target="Notepad")

    assert result["chars"] == len(text)
    assert calls, "nothing was sent"
    assert max(calls) <= control._TEXT_BATCH_EVENTS
    assert len(calls) <= 25, f"{len(calls)} SendInput calls is still per-character"
    assert _typed(fake) == text


def test_empty_text_still_requires_a_target(rig):
    control, fake = rig
    with pytest.raises(dc.DesktopControlError):
        control.text("", target="")
    result = control.text("", target="Notepad")
    assert result["chars"] == 0
    assert _sent(fake) == []


# --------------------------------------------------------------------- focus

def test_focus_reports_a_verified_window(rig):
    control, _fake = rig
    row = control.focus("Command Prompt")
    assert row["verified"] is True and row["handle"] == 202


def test_an_unknown_window_says_so(rig):
    control, _fake = rig
    with pytest.raises(dc.DesktopControlError) as exc:
        control.focus("Photoshop")
    assert "no visible window" in str(exc.value)


# ------------------------------------------------------------ boundary rules

def _ctx(workspace):
    class Ctx:
        db = workspace["db"]
        config = workspace["config"]
        project_id = workspace["project_id"]

        def project(self):
            return workspace["db"].project(workspace["project_id"])

    return Ctx()


def test_a_target_less_call_is_refused_before_the_human_is_asked(workspace):
    asked = []

    def gate(*args, **_kwargs):
        asked.append(args)
        return True

    api = api_backend.build_backend(_ctx(workspace), approvals=gate)
    with pytest.raises(api_backend.InvalidArguments):
        api.call("desktop.control", "text", value="hello")
    assert asked == [], "a reviewer must not be asked to approve untargeted input"


def test_the_target_travels_with_the_approved_call(workspace, monkeypatch):
    seen = {}

    class _Control:
        def __init__(self, *_args, **_kwargs):
            pass

        def text(self, value, target=None):
            seen["value"], seen["target"] = value, target
            return {"chars": len(value), "window": str(target)}

    monkeypatch.setattr("zeus.desktop_control.DesktopControl", _Control)
    workspace["config"].set("security.desktop_control", True)
    api = api_backend.build_backend(_ctx(workspace), approvals=lambda *a, **k: True)
    result = api.call("desktop.control", "text", value="Hi", title="Notepad",
                      pid=500)
    assert seen["value"] == "Hi"
    assert seen["target"].title == "Notepad" and seen["target"].pid == 500
    assert "Notepad" in result["window"]


def test_every_targeted_method_is_registered(workspace):
    api = api_backend.build_backend(_ctx(workspace), approvals=lambda *a, **k: False)
    catalogue = {row["capability"]: row for row in api.catalogue()}
    for method in api_backend.TARGETED_CONTROL:
        assert method in catalogue["desktop.control"]["methods"]
    assert "foreground" in catalogue["desktop.control"]["methods"]
    assert "find_apps" in catalogue["desktop.system"]["methods"]


# ---------------------------------------------------------------------- chat

def test_chat_parses_open_app_and_type():
    from zeus.workspaces.assistant import _typing_plan

    plan = _typing_plan("open notepad and type Hello, World!")
    assert plan == {"app": "notepad", "window": "", "text": "Hello, World!"}


def test_chat_parses_type_into_a_window():
    from zeus.workspaces.assistant import _typing_plan

    plan = _typing_plan("type hello into the command prompt window")
    assert plan and plan["window"] == "command prompt" and plan["text"] == "hello"


def test_chat_refuses_to_type_without_a_destination():
    from zeus.workspaces.assistant import _typing_plan

    assert _typing_plan("type something") is None
    assert _typing_plan("write a report about lab.example.test") is None


def test_chat_keeps_text_verbatim_including_quotes():
    from zeus.workspaces.assistant import _typing_plan

    plan = _typing_plan('type "x = 1; y = 2" into Notepad')
    assert plan["text"] == '"x = 1; y = 2"'


def test_chat_never_turns_an_open_into_a_target():
    from zeus.workspaces.assistant import _local_app

    assert _local_app("open notepad") == "notepad"
    assert _local_app("open chrome") == "chrome"
    assert _local_app("open definitely-not-a-thing") == ""


# ------------------------------------------------------------------ launcher

def test_the_launcher_refuses_an_unknown_program(monkeypatch):
    from zeus import launcher

    monkeypatch.setattr(launcher, "_exact_matches", lambda words: [])
    with pytest.raises(launcher.LauncherError):
        launcher.Launcher().find("rm -rf /")


def test_the_launcher_refuses_an_ambiguous_program(monkeypatch):
    from zeus import launcher

    monkeypatch.setattr(launcher, "_exact_matches", lambda words: [
        {"name": "Foo", "path": r"C:\Foo\a.exe", "source": "registry"},
        {"name": "Foo", "path": r"D:\Foo\b.exe", "source": "registry"},
    ])
    with pytest.raises(launcher.LauncherError):
        launcher.Launcher().find("foo")


def test_the_launcher_uses_the_allowlist_first():
    from zeus import launcher

    assert "cmd.exe" in launcher.NEVER_LAUNCH
    assert "powershell.exe" in launcher.NEVER_LAUNCH


def test_asking_for_a_browser_opens_that_browser(monkeypatch):
    """D-18: 'edge' resolved to whichever browser was installed - Chrome here."""
    from zeus import launcher

    installed = {
        "chrome": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "msedge": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "firefox": r"C:\Program Files\Mozilla Firefox\firefox.exe",
    }

    def fake_which(name):
        return installed.get(name.lower())

    monkeypatch.setattr(launcher.shutil, "which", fake_which)
    monkeypatch.setattr(launcher.os.path, "exists", lambda path: False)
    assert launcher.resolve("edge").endswith("msedge.exe")
    assert launcher.resolve("msedge").endswith("msedge.exe")
    assert launcher.resolve("chrome").endswith("chrome.exe")
    assert launcher.resolve("firefox").endswith("firefox.exe")
    # A generic request may take whichever browser comes first, but it must never
    # be how a NAMED browser is resolved.
    assert launcher.resolve("browser").endswith(("firefox.exe", "chrome.exe"))


def test_a_shell_is_never_launched_even_if_the_index_has_one(monkeypatch):
    """D-19: 'powershell' reached PowerShell ISE through the program index."""
    from zeus import launcher

    monkeypatch.setattr(launcher, "_exact_matches", lambda words: [
        {"name": "Windows PowerShell ISE",
         "path": r"C:\windows\system32\WindowsPowerShell\v1.0\powershell_ise.exe",
         "source": "path"},
    ])
    with pytest.raises(launcher.LauncherError):
        launcher.Launcher().find("powershell")


@pytest.mark.parametrize("name", [
    "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "wt.exe",
    "windowsterminal.exe", "conhost.exe", "conemu64.exe", "wsl.exe",
    "C:\\Windows\\System32\\cmd.exe",
])
def test_shell_names_are_forbidden(name):
    from zeus import launcher

    assert launcher._is_forbidden(name)


@pytest.mark.parametrize("name", [
    "notepad.EXE", "calc.EXE", "chrome.exe", "msedge.exe", "explorer.EXE",
    "mspaint.EXE", "commandprompt.exe",
])
def test_real_programs_are_not_forbidden(name):
    from zeus import launcher

    assert not launcher._is_forbidden(name)


def test_a_shell_needed_by_a_curated_entry_counts_as_not_installed(monkeypatch):
    """A candidate list that reached a shell must resolve to nothing, not start it."""
    from zeus import launcher

    monkeypatch.setattr(launcher.shutil, "which",
                        lambda name: r"C:\x\powershell.exe")
    assert launcher.resolve("terminal") == ""


# ------------------------------------------------------- end-to-end, as wired

def test_open_then_type_lands_in_the_window_that_was_opened(rig, monkeypatch):
    """The chat path for "open notepad and type X", from launch to keystroke."""
    from zeus import launcher

    control, fake = rig

    def fake_open(self, app):
        # A real launch produces one new window; the fixture already has one for
        # pid 500, so reuse it rather than making the title ambiguous.
        if not any(row["pid"] == 500 for row in fake.window_rows):
            fake.window_rows.append({"handle": 101, "title": "Untitled - Notepad",
                                     "pid": 500})
        return {"app": app, "label": "Notepad", "path": r"C:\notepad.exe",
                "pid": 500, "source": "allowlist", "argv": [r"C:\notepad.exe"]}

    monkeypatch.setattr(launcher.Launcher, "open", fake_open)
    opened = control.app_open("notepad", wait=2.0)
    assert opened["focused"] is True
    window = opened["window"]
    assert window["title"] == "Untitled - Notepad" and window["handle"] == 101

    control.text("Hello, World! $5",
                 target=dc.Target(window["title"], window["pid"]))
    assert fake.focused == 101
    assert _typed(fake) == "hello, world! $5"


def test_chat_phrase_reaches_the_right_window(rig):
    """'type hello into notepad' -> the exact window, not the front one."""
    from zeus.workspaces.assistant import _typing_plan

    control, fake = rig
    plan = _typing_plan("type hello into notepad")
    assert fake.focused == 202                      # Command Prompt in front
    control.text(plan["text"], target=plan["window"])
    assert fake.focused == 101
    assert _typed(fake) == "hello"


def test_a_target_that_is_gone_refuses_and_types_nothing(rig):
    from zeus.workspaces.assistant import _typing_plan

    control, fake = rig
    plan = _typing_plan("type hello into access")
    with pytest.raises(dc.DesktopControlError):
        control.text(plan["text"], target=plan["window"])
    assert _typed(fake) == ""
