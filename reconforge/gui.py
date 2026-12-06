"""ReconForge GUI (CustomTkinter) - Windows-first, runs anywhere Tk runs.

Launch: ``reconforge-gui`` or ``python -m reconforge.gui``.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import PhotoImage, messagebox, ttk

import customtkinter as ctk

from reconforge import __version__
from reconforge.core import config, registry
from reconforge.core.engine import ScanResult
from reconforge.core.target import TARGET_KINDS, TargetError, detect_kind, parse_target
from reconforge.core.verbose import flavor_for

_MONO = "Consolas"

# ══════════════════════════════════════════════════════════════════════ THEMES ══
#
#  Each theme is a plain dict.  The app reads from self._T everywhere so
#  swapping the dict is the only thing needed to repaint everything.
#
#  FONT      family used for every label, entry, button and menu
#  RADIUS    corner radius in pixels; 0 keeps the crisp terminal look
#  SCANLINE  a colour means draw scanlines, None means don't
#
THEMES: dict[str, dict] = {
    "MATRIX": {
        # ── Option 1 — phosphor-green terminal ─────────────────────────────
        "label":      "MATRIX",
        "BG":         "#0a0a0a",   # near-black canvas
        "PANEL":      "#0f0f0f",   # lifted panel surface
        "CARD":       "#111111",   # card / inner surface
        "BORDER":     "#1a3a1a",   # dim green border
        "PRIMARY":    "#00ff41",   # phosphor green — main text / accent
        "DIM":        "#00aa2b",   # secondary / label text
        "MID":        "#005c17",   # hover / disabled / mid-tone
        "AMBER":      "#ffb000",   # warning / report status
        "RED":        "#ff2222",   # errors
        "CYAN":       "#00e5ff",   # JSON inspector text
        "WHITE":      "#e0ffe0",   # near-white labels
        "GRAY":       "#2a3a2a",   # button surface
        "GRAY2":      "#1a2a1a",   # button hover
        "SCANLINE":   None,        # no scanlines
        "FONT":       _MONO,       # monospace keeps the terminal feel
        "RADIUS":     0,           # crisp corners
    },
    "MODERN": {
        # ── clean dark UI: blue accent, rounded corners, sans-serif ─────────
        "label":      "MODERN",
        "BG":         "#0f1419",   # blue-black canvas
        "PANEL":      "#161c24",   # raised panel
        "CARD":       "#1c242e",   # card / inner surface
        "BORDER":     "#2c3846",   # soft grey-blue border
        "PRIMARY":    "#4da3ff",   # accent blue - main text
        "DIM":        "#8494a7",   # secondary text
        "MID":        "#263140",   # hover / disabled
        "AMBER":      "#f2b544",   # warnings
        "RED":        "#ff5c5c",   # errors
        "CYAN":       "#46d6c8",   # JSON inspector text
        "WHITE":      "#e8eef5",   # near-white labels
        "GRAY":       "#232d39",   # button surface
        "GRAY2":      "#2c3846",   # button hover
        "SCANLINE":   None,        # no scanlines
        "FONT":       "Segoe UI",  # sans-serif reads as a modern app
        "RADIUS":     10,          # rounded corners
    },
    "PIXEL": {
        # ── 90s pixel-art palette: magenta, cyan and yellow on purple ──────
        "label":      "PIXEL",
        "BG":         "#14092b",   # deep purple-black
        "PANEL":      "#1e0f3d",   # lifted purple panel
        "CARD":       "#27154f",   # card surface
        "BORDER":     "#7b3fbf",   # bright purple border
        "PRIMARY":    "#ff5ff2",   # hot magenta - main text
        "DIM":        "#b983ff",   # light lavender
        "MID":        "#4b2a80",   # hover / disabled
        "AMBER":      "#ffe94d",   # arcade yellow
        "RED":        "#ff4d6d",   # errors
        "CYAN":       "#4de1ff",   # electric cyan
        "WHITE":      "#f6e9ff",   # near-white with a lilac tint
        "GRAY":       "#3a2066",   # button surface
        "GRAY2":      "#2a1550",   # button hover
        "SCANLINE":   None,        # no scanlines
        "FONT":       _MONO,       # monospace suits the pixel look
        "RADIUS":     0,           # hard pixel edges
    },
}

# The dropdown shows THEMES[...]["label"]; this maps it back to the key.
THEME_BY_LABEL: dict[str, str] = {t["label"]: k for k, t in THEMES.items()}

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


# ═══════════════════════════════════════════════════════════════ FONT HELPER ══
#
#  _F() runs while the UI is being built, so it has to follow the active
#  theme.  _retheme() keeps this in step and re-fonts every widget it owns.
#
_FONT_FAMILY: str = _MONO


def _F(size: int = 12, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=_FONT_FAMILY, size=size, weight=weight)


# ══════════════════════════════════════════════════════════ TREEVIEW STYLING ══

def _apply_treeview_style(T: dict) -> None:
    """Re-style the ttk Treeview to match the active theme."""
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("Hacker.Treeview",
                    background=T["CARD"],
                    foreground=T["PRIMARY"],
                    fieldbackground=T["CARD"],
                    bordercolor=T["BORDER"],
                    borderwidth=1,
                    rowheight=22,
                    font=(T.get("FONT", _MONO), 11))
    style.configure("Hacker.Treeview.Heading",
                    background=T["BG"],
                    foreground=T["DIM"],
                    bordercolor=T["BORDER"],
                    borderwidth=1,
                    font=(T.get("FONT", _MONO), 11, "bold"),
                    relief="flat")
    style.map("Hacker.Treeview",
              background=[("selected", T["MID"])],
              foreground=[("selected", T["PRIMARY"])])
    style.map("Hacker.Treeview.Heading",
              background=[("active", T["GRAY2"])])


# ══════════════════════════════════════════════════════════════════════ ICON ══

def _find_assets_dir() -> Path:
    pkg = Path(__file__).resolve().parent / "assets"
    if pkg.exists():
        return pkg
    return Path(__file__).resolve().parents[2] / "assets"


ASSETS = _find_assets_dir()


def _icon_log(msg: str) -> None:
    try:
        log = Path(os.environ.get("TEMP", ".")) / "reconforge_icon_debug.log"
        with log.open("a", encoding="utf-8") as fh:
            fh.write(msg + "\n")
    except OSError:
        pass


def _window_icon(window) -> None:
    """Apply the brand icon to title bar AND taskbar.

    The Windows taskbar honours the window's raster icon (set via
    ``iconphoto``); ``iconbitmap`` alone can silently fail or set a NULL
    small-icon, leaving Tk's default feather. Order: iconbitmap first,
    iconphoto last so the raster icon has the final word. Applied again
    shortly after mapping because the taskbar samples the icon at first
    paint.
    """
    if sys.platform != "win32":
        return

    def apply() -> None:
        ico = ASSETS / "icon.ico"
        png = ASSETS / "icon.png"
        _icon_log(f"apply: ico={ico} exists={ico.exists()} png={png} exists={png.exists()}")
        if ico.exists():
            try:
                window.iconbitmap(str(ico))
                _icon_log("iconbitmap: OK")
            except Exception as exc:  # noqa: BLE001
                _icon_log(f"iconbitmap FAILED: {exc!r}")
        if png.exists():
            try:
                img = PhotoImage(file=str(png))
                window.iconphoto(True, img)
                window._reconforge_icon_ref = img
                _icon_log("iconphoto: OK")
            except Exception as exc:  # noqa: BLE001
                _icon_log(f"iconphoto FAILED: {exc!r}")

    apply()
    window.after(300, apply)


# ══════════════════════════════════════════════════════════════ APPLICATION ══

class ReconForgeApp(ctk.CTk):

    def __init__(self) -> None:
        super().__init__()

        # ── active theme ───────────────────────────────────────────────────
        self._theme_name: str  = "MATRIX"
        self._T:          dict = THEMES["MATRIX"]

        self.configure(fg_color=self._T["BG"])
        self.title(f"ReconForge {__version__}  //  OSINT Reconnaissance Terminal")
        self.geometry("1240x800")
        self.minsize(980, 660)
        _window_icon(self)
        _apply_treeview_style(self._T)

        # ── functional state (unchanged from original) ─────────────────────
        self.events:       queue.Queue       = queue.Queue()
        self.keys                            = config.load_keys()
        self.result:       ScanResult | None = None
        self.report_dir:   Path | None       = None
        self.scanning:     bool              = False
        self.module_total: int               = 0
        self.module_done:  int               = 0
        registry.load_builtin_modules()

        # ── scanline overlay (only drawn by themes that set SCANLINE) ──────
        self._scanline_canvas: tk.Canvas | None = None
        self._init_scanline_canvas()

        # ── widget tracking lists (populated by _build_*) ─────────────────
        self._rw_panels:    list = []
        self._rw_cards:     list = []
        self._rw_bg:        list = []
        self._rw_dividers:  list = []
        self._rw_scroll:    list = []
        self._rw_lbl_pri:   list = []   # PRIMARY colour labels
        self._rw_lbl_dim:   list = []   # DIM colour labels
        self._rw_lbl_amb:   list = []   # AMBER colour labels
        self._rw_lbl_wht:   list = []   # WHITE colour labels
        self._rw_tx_green:  list = []   # log textbox  (PRIMARY text)
        self._rw_tx_cyan:   list = []   # JSON inspector (CYAN text)
        self._rw_entries:   list = []
        self._rw_menus:     list = []
        self._rw_btn_norm:  list = []
        self._rw_btn_acc:   list = []
        self._rw_switch:    object = None
        self._rw_tab_bar:   object = None

        self._build_ui()
        self._refresh_key_status()
        self.after(100, self._poll_events)

    # ══════════════════════════════════════════════════════════ THEME SYSTEM ══

    def _init_scanline_canvas(self) -> None:
        """Create the scanline canvas once; show/hide per theme."""
        self._scanline_canvas = tk.Canvas(
            self,
            highlightthickness=0,
            bg=self._T["BG"],
        )
        self.bind("<Configure>", self._on_resize)

    def _on_resize(self, _event=None) -> None:
        if self._T.get("SCANLINE"):
            self.after_idle(self._draw_scanlines)

    def _draw_scanlines(self) -> None:
        c = self._scanline_canvas
        if not c:
            return
        T  = self._T
        c.delete("all")
        c.configure(bg=T["BG"])
        w  = self.winfo_width()  or 1240
        h  = self.winfo_height() or 800
        lc = T.get("SCANLINE") or T["BG"]
        for y in range(0, h, 3):          # every 3rd pixel → one dark line
            c.create_line(0, y, w, y, fill=lc, width=1)

    def _show_scanlines(self) -> None:
        if not self._scanline_canvas:
            return
        self._scanline_canvas.place(x=0, y=0, relwidth=1, relheight=1)
        # Canvas overrides .lower() with the *item*-stacking method, so calling
        # it on the widget itself raises TclError. Go through Misc explicitly.
        tk.Misc.lower(self._scanline_canvas)
        self._draw_scanlines()

    def _hide_scanlines(self) -> None:
        if self._scanline_canvas:
            self._scanline_canvas.place_forget()

    def _retheme_tree(self, family: str) -> None:
        """Walk every widget and apply the theme's font and corner radius.

        Both are baked in when a widget is built, so a theme swap has to
        revisit the whole tree - the retheme lists further down only carry
        colours.  Dividers are left square on purpose: a 1px hairline with a
        rounded corner draws as nothing at all.
        """
        radius = self._T.get("RADIUS", 0)
        square = set(self._rw_dividers)

        def walk(w):
            yield w
            for child in w.winfo_children():
                yield from walk(child)

        for w in walk(self):
            try:
                font = w.cget("font")
            except Exception:
                font = None                       # this widget has no font
            if isinstance(font, ctk.CTkFont):
                try:
                    w.configure(font=ctk.CTkFont(family=family,
                                                 size=font.cget("size"),
                                                 weight=font.cget("weight")))
                except Exception:
                    pass
            if w in square:
                continue
            try:
                w.cget("corner_radius")
            except Exception:
                continue                          # this widget has no corners
            try:
                w.configure(corner_radius=radius)
            except Exception:
                pass

    def switch_theme(self, name: str) -> None:
        """Public entry-point: change active theme and repaint everything."""
        if name not in THEMES:
            return
        self._theme_name = name
        self._T          = THEMES[name]
        # keep the dropdown in step (it displays THEMES[...]["label"], not the key)
        if hasattr(self, "_theme_var"):
            self._theme_var.set(THEMES[name]["label"])
        self._retheme()

    def _retheme(self) -> None:
        """Reconfigure every tracked widget to match self._T."""
        global _FONT_FAMILY
        T = self._T

        # font family and corner radius first, so the colour retheme below is
        # applied to widgets that are already the right shape
        _FONT_FAMILY = T.get("FONT", _MONO)
        self._retheme_tree(_FONT_FAMILY)

        # window canvas
        self.configure(fg_color=T["BG"])

        # ttk treeview
        _apply_treeview_style(T)

        # scanlines
        if T.get("SCANLINE"):
            self._show_scanlines()
        else:
            self._hide_scanlines()

        # frames
        for w in self._rw_panels:
            w.configure(fg_color=T["PANEL"], border_color=T["BORDER"])
        for w in self._rw_cards:
            w.configure(fg_color=T["CARD"], border_color=T["BORDER"])
        for w in self._rw_bg:
            w.configure(fg_color=T["BG"])
        for w in self._rw_dividers:
            w.configure(fg_color=T["BORDER"])
        for w in self._rw_scroll:
            w.configure(fg_color=T["PANEL"],
                        scrollbar_button_color=T["GRAY"],
                        scrollbar_button_hover_color=T["GRAY2"])

        # labels
        for w in self._rw_lbl_pri:
            w.configure(text_color=T["PRIMARY"])
        for w in self._rw_lbl_dim:
            w.configure(text_color=T["DIM"])
        for w in self._rw_lbl_amb:
            w.configure(text_color=T["AMBER"])
        for w in self._rw_lbl_wht:
            w.configure(text_color=T["WHITE"])

        # textboxes
        _tb_kw = dict(scrollbar_button_color=T["GRAY"],
                      scrollbar_button_hover_color=T["GRAY2"],
                      border_color=T["BORDER"])
        for w in self._rw_tx_green:
            w.configure(fg_color=T["CARD"], text_color=T["PRIMARY"], **_tb_kw)
        for w in self._rw_tx_cyan:
            w.configure(fg_color=T["CARD"], text_color=T["CYAN"], **_tb_kw)

        # entries
        for w in self._rw_entries:
            w.configure(fg_color=T["CARD"], border_color=T["BORDER"],
                        text_color=T["PRIMARY"],
                        placeholder_text_color=T["MID"])

        # option menus
        for w in self._rw_menus:
            w.configure(fg_color=T["CARD"],
                        button_color=T["GRAY"],
                        button_hover_color=T["GRAY2"],
                        dropdown_fg_color=T["CARD"],
                        dropdown_hover_color=T["GRAY2"],
                        dropdown_text_color=T["PRIMARY"],
                        text_color=T["PRIMARY"])

        # buttons
        for w in self._rw_btn_norm:
            w.configure(fg_color=T["GRAY"], hover_color=T["GRAY2"],
                        text_color=T["DIM"], border_color=T["BORDER"])
        for w in self._rw_btn_acc:
            w.configure(fg_color=T["PRIMARY"], hover_color=T["DIM"],
                        text_color=T["BG"], border_color=T["BORDER"])

        # progress bar
        if hasattr(self, "progress") and self.progress:
            self.progress.configure(fg_color=T["CARD"],
                                    progress_color=T["PRIMARY"],
                                    border_color=T["BORDER"])

        # switch
        if self._rw_switch:
            self._rw_switch.configure(
                button_color=T["PRIMARY"], button_hover_color=T["DIM"],
                progress_color=T["MID"], fg_color=T["GRAY2"],
                text_color=T["DIM"])

        # scan button (text may say "[ SCANNING... ]", colour stays correct)
        if hasattr(self, "scan_btn") and not self.scanning:
            self.scan_btn.configure(fg_color=T["PRIMARY"], hover_color=T["DIM"],
                                    text_color=T["BG"], border_color=T["BORDER"])

        # tab bar + tab buttons
        if self._rw_tab_bar:
            self._rw_tab_bar.configure(fg_color=T["PANEL"],
                                       border_color=T["BORDER"])
        current = self._tab_var.get() if hasattr(self, "_tab_var") else "LOG"
        for name, btn in self._tab_buttons.items():
            if name == current:
                btn.configure(fg_color=T["PRIMARY"], text_color=T["BG"])
            else:
                btn.configure(fg_color=T["PANEL"], text_color=T["DIM"],
                              hover_color=T["MID"])

        # report label — keep GREEN after a scan, AMBER before
        if hasattr(self, "report_label"):
            if self.result:
                self.report_label.configure(text_color=T["PRIMARY"])
            else:
                self.report_label.configure(text_color=T["AMBER"])

        # status / key labels
        if hasattr(self, "status_label"):
            self.status_label.configure(text_color=T["PRIMARY"])
        if hasattr(self, "key_label"):
            self.key_label.configure(text_color=T["DIM"])

        # checkboxes are re-created by _refresh_modules so they pick up T
        self._refresh_modules()

    # ══════════════════════════════════════════════════════════════ FACTORIES ══
    # These small helpers create + track a widget in one call.

    def _panel(self, parent, **kw) -> ctk.CTkFrame:
        T = self._T
        w = ctk.CTkFrame(parent, fg_color=T["PANEL"], corner_radius=T.get("RADIUS", 0),
                         border_width=1, border_color=T["BORDER"], **kw)
        self._rw_panels.append(w)
        return w

    def _card(self, parent, **kw) -> ctk.CTkFrame:
        T = self._T
        w = ctk.CTkFrame(parent, fg_color=T["CARD"], corner_radius=T.get("RADIUS", 0),
                         border_width=1, border_color=T["BORDER"], **kw)
        self._rw_cards.append(w)
        return w

    def _bg_frame(self, parent, **kw) -> ctk.CTkFrame:
        T = self._T
        w = ctk.CTkFrame(parent, fg_color=T["BG"], corner_radius=T.get("RADIUS", 0), **kw)
        self._rw_bg.append(w)
        return w

    def _divider(self, parent) -> ctk.CTkFrame:
        T = self._T
        # Width AND height, so it renders as a 1px hairline whichever way it
        # is packed. Without an explicit width the header's fill="y" dividers
        # balloon to hundreds of px and push the toolbar's right-hand buttons
        # off the left edge of the window. fill="x" still overrides the width
        # for the horizontal dividers.
        w = ctk.CTkFrame(parent, width=1, height=1, fg_color=T["BORDER"],
                         corner_radius=0)   # a hairline is never rounded
        self._rw_dividers.append(w)
        return w

    def _lbl(self, parent, text: str, colour: str = "DIM", size: int = 11,
             bold: bool = False, **kw) -> ctk.CTkLabel:
        T    = self._T
        col  = T[colour]
        font = _F(size, "bold" if bold else "normal")
        w    = ctk.CTkLabel(parent, text=text, font=font, text_color=col, **kw)
        dest = {"PRIMARY": self._rw_lbl_pri, "DIM": self._rw_lbl_dim,
                "AMBER":   self._rw_lbl_amb, "WHITE": self._rw_lbl_wht}.get(colour)
        if dest is not None:
            dest.append(w)
        return w

    def _entry(self, parent, **kw) -> ctk.CTkEntry:
        T = self._T
        w = ctk.CTkEntry(parent, fg_color=T["CARD"], border_color=T["BORDER"],
                         text_color=T["PRIMARY"],
                         placeholder_text_color=T["MID"],
                         font=_F(12), corner_radius=T.get("RADIUS", 0), **kw)
        self._rw_entries.append(w)
        return w

    def _menu(self, parent, **kw) -> ctk.CTkOptionMenu:
        T = self._T
        w = ctk.CTkOptionMenu(parent,
                              fg_color=T["CARD"],
                              button_color=T["GRAY"],
                              button_hover_color=T["GRAY2"],
                              dropdown_fg_color=T["CARD"],
                              dropdown_hover_color=T["GRAY2"],
                              dropdown_text_color=T["PRIMARY"],
                              text_color=T["PRIMARY"],
                              font=_F(11), corner_radius=T.get("RADIUS", 0), **kw)
        self._rw_menus.append(w)
        return w

    def _btn(self, parent, text: str, accent: bool = False, **kw) -> ctk.CTkButton:
        T = self._T
        if accent:
            w = ctk.CTkButton(parent, text=text,
                              fg_color=T["PRIMARY"], hover_color=T["DIM"],
                              text_color=T["BG"], font=_F(11, "bold"),
                              corner_radius=T.get("RADIUS", 0), border_width=1,
                              border_color=T["BORDER"], **kw)
            self._rw_btn_acc.append(w)
        else:
            w = ctk.CTkButton(parent, text=text,
                              fg_color=T["GRAY"], hover_color=T["GRAY2"],
                              text_color=T["DIM"], font=_F(11, "bold"),
                              corner_radius=T.get("RADIUS", 0), border_width=1,
                              border_color=T["BORDER"], **kw)
            self._rw_btn_norm.append(w)
        return w

    def _scrollable(self, parent, **kw) -> ctk.CTkScrollableFrame:
        T = self._T
        w = ctk.CTkScrollableFrame(parent, fg_color=T["PANEL"],
                                   scrollbar_button_color=T["GRAY"],
                                   scrollbar_button_hover_color=T["GRAY2"], **kw)
        self._rw_scroll.append(w)
        return w

    # ══════════════════════════════════════════════════════════════ BUILD UI ══

    def _build_ui(self) -> None:
        self._build_header()
        self._build_body()
        self._build_footer()

    # ─── header bar ────────────────────────────────────────────────────────────

    def _build_header(self) -> None:
        T   = self._T
        top = self._panel(self)
        top.pack(fill="x")

        # Right-hand actions are packed FIRST. The Tk packer reserves a
        # side="right" widget's width in the order it is packed, so claiming
        # this space up-front is what keeps a tight toolbar from squeezing
        # [ SCAN ] down to a few pixels. Packed in this order they still read
        # SCAN then API KEYS.
        self.scan_btn = self._btn(top, text="[ SCAN ]", width=110,
                                  accent=True, command=self.start_scan)
        self.scan_btn.pack(side="right", padx=4, pady=10)
        # scan_btn managed separately in _retheme (text changes during scan)
        self._rw_btn_acc.remove(self.scan_btn)

        self._btn(top, text="[ API KEYS ]", width=100,
                  command=self._open_keys_dialog).pack(side="right", padx=(4, 16),
                                                       pady=10)

        # wordmark
        brand = ctk.CTkLabel(top, text="[ RECONFORGE ]",
                             font=_F(15, "bold"), text_color=T["PRIMARY"])
        brand.pack(side="left", padx=(16, 14), pady=10)
        self._rw_lbl_pri.append(brand)

        self._divider(top).pack(side="left", fill="y", padx=0, pady=8)

        # target field.  Deliberately a fixed width and NOT expand=True: an
        # expanding widget in the middle of a packed row silently steals width
        # from every widget packed after it, which is what flattened the theme
        # dropdown.  Spare room is handed to the spacer at the end of the row.
        self.target_entry = self._entry(
            top, width=290,
            placeholder_text="target: domain / email / phone / name / username / IP",
        )
        self.target_entry.pack(side="left", padx=(16, 6), pady=10)

        # type / profile menus
        self.kind_var = ctk.StringVar(value="auto")
        self._menu(top, variable=self.kind_var, width=115,
                   values=["auto", *TARGET_KINDS]).pack(side="left", padx=4, pady=10)

        self.profile_var = ctk.StringVar(value="Passive")
        self._menu(top, variable=self.profile_var, width=110,
                   values=["Passive", "Active"]).pack(side="left", padx=4, pady=10)

        # AI switch
        self.ai_var = ctk.BooleanVar(value=False)
        ai_sw = ctk.CTkSwitch(top, text="AI", variable=self.ai_var,
                               font=_F(11), text_color=T["DIM"],
                               button_color=T["PRIMARY"],
                               button_hover_color=T["DIM"],
                               progress_color=T["MID"],
                               fg_color=T["GRAY2"])
        ai_sw.pack(side="left", padx=(8, 4), pady=10)
        self._rw_switch = ai_sw

        # ── theme selector ──────────────────────────────────────────────────
        self._divider(top).pack(side="left", fill="y", padx=6, pady=8)

        self._lbl(top, "THEME:", colour="DIM", size=9).pack(
            side="left", padx=(0, 4), pady=10)

        self._theme_var = ctk.StringVar(value=THEMES["MATRIX"]["label"])
        theme_menu = self._menu(
            top,
            variable=self._theme_var,
            width=130,
            values=list(THEME_BY_LABEL),
            command=self._on_theme_select,
        )
        theme_menu.pack(side="left", padx=(0, 4), pady=10)

        # ...and the leftover width is absorbed here, at the END of the row.
        # The explicit height matters: with expand=True and only fill="x",
        # Tk also hands a frame the spare VERTICAL space, so an unstated
        # height would inflate the panel, which creates more spare space,
        # which inflates it again. Matching the buttons' height caps it.
        ctk.CTkFrame(top, fg_color="transparent", height=35).pack(
            side="left", expand=True, fill="x", pady=10)

    def _on_theme_select(self, value: str) -> None:
        self.switch_theme(THEME_BY_LABEL.get(value, self._theme_name))

    # ─── body ──────────────────────────────────────────────────────────────────

    def _build_body(self) -> None:
        body = self._bg_frame(self)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        self._build_main(body)

    def _build_sidebar(self, parent) -> None:
        T    = self._T
        left = ctk.CTkFrame(parent, fg_color=T["PANEL"], corner_radius=T.get("RADIUS", 0),
                             width=230, border_width=1, border_color=T["BORDER"])
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        self._rw_panels.append(left)

        self._lbl(left, "[ MODULES ]", colour="DIM", size=11,
                  bold=True).pack(padx=10, pady=(10, 4), anchor="w")
        self._divider(left).pack(fill="x", padx=6, pady=(0, 4))

        self.module_list = self._scrollable(left)
        self.module_list.pack(fill="both", expand=True, padx=4)

        self.module_checks: dict[str, ctk.CTkCheckBox] = {}
        self.kind_var.trace_add("write", lambda *_: self._refresh_modules())
        self.target_entry.bind("<KeyRelease>", lambda *_: self._refresh_modules())
        self._refresh_modules()

        self._divider(left).pack(fill="x", padx=6, pady=4)
        btn_row = ctk.CTkFrame(left, fg_color="transparent")
        btn_row.pack(fill="x", padx=6, pady=(0, 10))
        self._btn(btn_row, "ALL",  width=90,
                  command=lambda: [v.select()   for v in self.module_checks.values()]
                  ).pack(side="left", padx=(0, 4))
        self._btn(btn_row, "NONE", width=90,
                  command=lambda: [v.deselect() for v in self.module_checks.values()]
                  ).pack(side="left")

    def _build_main(self, parent) -> None:
        T     = self._T
        right = self._bg_frame(parent)
        right.pack(side="left", fill="both", expand=True)

        # custom tab bar
        self._tab_var = ctk.StringVar(value="LOG")
        tab_bar = ctk.CTkFrame(right, fg_color=T["PANEL"], corner_radius=T.get("RADIUS", 0),
                               border_width=1, border_color=T["BORDER"])
        tab_bar.pack(fill="x")
        self._rw_tab_bar = tab_bar

        self._tab_frames:  dict[str, ctk.CTkFrame]  = {}
        self._tab_buttons: dict[str, ctk.CTkButton] = {}

        for name in ("LOG", "RESULTS", "PLATFORMS", "REPORT"):
            active = (name == "LOG")
            btn = ctk.CTkButton(
                tab_bar, text=f" {name} ", font=_F(11, "bold"),
                fg_color=T["PRIMARY"] if active else T["PANEL"],
                hover_color=T["MID"],
                text_color=T["BG"] if active else T["DIM"],
                corner_radius=T.get("RADIUS", 0), border_width=0, width=100, height=30,
                command=lambda n=name: self._switch_tab(n),
            )
            btn.pack(side="left")
            self._tab_buttons[name] = btn

        content = self._bg_frame(right)
        content.pack(fill="both", expand=True)

        for name in ("LOG", "RESULTS", "PLATFORMS", "REPORT"):
            f = ctk.CTkFrame(content, fg_color=T["BG"], corner_radius=T.get("RADIUS", 0))
            self._tab_frames[name] = f
            self._rw_bg.append(f)

        self._build_tab_log(self._tab_frames["LOG"])
        self._build_tab_results(self._tab_frames["RESULTS"])
        self._build_tab_platforms(self._tab_frames["PLATFORMS"])
        self._build_tab_report(self._tab_frames["REPORT"])
        self._switch_tab("LOG")

    def _switch_tab(self, name: str) -> None:
        T = self._T
        for _n, frame in self._tab_frames.items():
            frame.pack_forget()
        for n, btn in self._tab_buttons.items():
            if n == name:
                btn.configure(fg_color=T["PRIMARY"], text_color=T["BG"])
            else:
                btn.configure(fg_color=T["PANEL"], text_color=T["DIM"],
                              hover_color=T["MID"])
        self._tab_frames[name].pack(fill="both", expand=True)
        self._tab_var.set(name)

    # ─── tab: LOG ──────────────────────────────────────────────────────────────

    def _build_tab_log(self, parent) -> None:
        T   = self._T
        hdr = self._card(parent)
        hdr.pack(fill="x", padx=8, pady=(8, 0))
        self._lbl(hdr, "// SCAN LOG — live output stream").pack(
            side="left", padx=8, pady=4)

        self.log_box = ctk.CTkTextbox(
            parent, font=_F(12), fg_color=T["CARD"], text_color=T["PRIMARY"],
            border_width=1, border_color=T["BORDER"], corner_radius=T.get("RADIUS", 0),
            scrollbar_button_color=T["GRAY"],
            scrollbar_button_hover_color=T["GRAY2"],
            wrap="none",
        )
        self.log_box.pack(fill="both", expand=True, padx=8, pady=8)
        self._rw_tx_green.append(self.log_box)
        self.log_box.configure(state="disabled")

        # boot message
        self.log_box.configure(state="normal")
        self.log_box.insert("end",
            "╔══════════════════════════════════════════════════════════╗\n"
            f"║  ReconForge {__version__:<48}║\n"
            "║  OSINT Reconnaissance Terminal                           ║\n"
            "╚══════════════════════════════════════════════════════════╝\n\n"
            "  [*] System ready. Enter a target above and press [ SCAN ].\n"
            "  [*] Passive profile: no traffic sent to target.\n"
            "  [!] Active profile: requires authorization.\n"
            "  [~] Switch themes with the THEME dropdown in the toolbar.\n\n"
        )
        self.log_box.configure(state="disabled")

    # ─── tab: RESULTS ──────────────────────────────────────────────────────────

    def _build_tab_results(self, parent) -> None:
        T   = self._T
        hdr = self._card(parent)
        hdr.pack(fill="x", padx=8, pady=(8, 0))
        self._lbl(hdr, "// MODULE RESULTS — click row to inspect JSON").pack(
            side="left", padx=8, pady=4)

        tf = ctk.CTkFrame(parent, fg_color=T["CARD"], corner_radius=T.get("RADIUS", 0),
                          border_width=1, border_color=T["BORDER"])
        tf.pack(fill="both", expand=True, padx=8, pady=(4, 0))
        self._rw_cards.append(tf)

        self.tree = ttk.Treeview(
            tf, style="Hacker.Treeview",
            columns=("status", "time", "detail"),
            show="tree headings", height=14,
        )
        self.tree.heading("#0",     text="MODULE")
        self.tree.heading("status", text="STATUS")
        self.tree.heading("time",   text="TIME")
        self.tree.heading("detail", text="DETAIL")
        self.tree.column("#0",     width=240, minwidth=160)
        self.tree.column("status", width=90,  anchor="center", minwidth=70)
        self.tree.column("time",   width=70,  anchor="e",      minwidth=50)
        self.tree.column("detail", width=440, minwidth=200)
        vsb = ttk.Scrollbar(tf, orient="vertical",   command=self.tree.yview)
        hsb = ttk.Scrollbar(tf, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side="right",  fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._show_module_data)

        self._divider(parent).pack(fill="x", padx=8)
        self._lbl(parent, "// JSON INSPECTOR").pack(anchor="w", padx=16, pady=(4, 0))

        self.data_box = ctk.CTkTextbox(
            parent, height=170, font=_F(11), fg_color=T["CARD"],
            text_color=T["CYAN"], border_width=1, border_color=T["BORDER"],
            corner_radius=T.get("RADIUS", 0), scrollbar_button_color=T["GRAY"],
            scrollbar_button_hover_color=T["GRAY2"], wrap="none",
        )
        self.data_box.pack(fill="x", padx=8, pady=(0, 8))
        self.data_box.insert("1.0",
                             "// Select a module row above to inspect its JSON output.")
        self.data_box.configure(state="disabled")
        self._rw_tx_cyan.append(self.data_box)

    # ─── tab: PLATFORMS ────────────────────────────────────────────────────────

    def _build_tab_platforms(self, parent) -> None:
        T   = self._T
        hdr = self._card(parent)
        hdr.pack(fill="x", padx=8, pady=(8, 0))
        self._lbl(hdr, "// PLATFORMS — 64+ sources for username scans").pack(
            side="left", padx=8, pady=4)

        tf = ctk.CTkFrame(parent, fg_color=T["CARD"], corner_radius=T.get("RADIUS", 0),
                          border_width=1, border_color=T["BORDER"])
        tf.pack(fill="both", expand=True, padx=8, pady=8)
        self._rw_cards.append(tf)

        self.plat_tree = ttk.Treeview(
            tf, style="Hacker.Treeview",
            columns=("category", "url"),
            show="tree headings", height=20,
        )
        self.plat_tree.heading("#0",       text="PLATFORM")
        self.plat_tree.heading("category", text="CATEGORY")
        self.plat_tree.heading("url",      text="URL TEMPLATE")
        self.plat_tree.column("#0",       width=200, minwidth=120)
        self.plat_tree.column("category", width=130, minwidth=90)
        self.plat_tree.column("url",      width=520, minwidth=200)
        vsb = ttk.Scrollbar(tf, orient="vertical",   command=self.plat_tree.yview)
        hsb = ttk.Scrollbar(tf, orient="horizontal", command=self.plat_tree.xview)
        self.plat_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side="right",  fill="y")
        hsb.pack(side="bottom", fill="x")
        self.plat_tree.pack(fill="both", expand=True)
        self._load_platform_rows()

    # ─── tab: REPORT ───────────────────────────────────────────────────────────

    def _build_tab_report(self, parent) -> None:
        T   = self._T
        hdr = self._card(parent)
        hdr.pack(fill="x", padx=8, pady=(8, 0))
        self._lbl(hdr, "// REPORTS — JSON · Markdown · HTML · summary.txt").pack(
            side="left", padx=8, pady=4)

        card = self._card(parent)
        card.pack(fill="x", padx=8, pady=8)

        info = ctk.CTkLabel(card,
                            text="  Reports are written automatically after each scan.\n"
                                 "  Output: reconforge_output/<target>_<timestamp>/",
                            font=_F(11), text_color=T["DIM"], justify="left")
        info.pack(padx=16, pady=(14, 6), anchor="w")
        self._rw_lbl_dim.append(info)

        self._divider(card).pack(fill="x", padx=8, pady=4)

        # report_label is NOT put in any tracking list — managed specially in _retheme
        self.report_label = ctk.CTkLabel(
            card, text="  [*] No scan completed yet.",
            font=_F(11), text_color=T["AMBER"], justify="left",
        )
        self.report_label.pack(padx=16, pady=(6, 14), anchor="w")

        self._divider(card).pack(fill="x", padx=8)
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=10)
        self._btn(row, "[ OPEN FOLDER ]",  width=150,
                  command=self._open_folder).pack(side="left", padx=(0, 8))
        self._btn(row, "[ COPY SUMMARY ]", width=150,
                  command=self._copy_summary).pack(side="left")

    # ─── footer ────────────────────────────────────────────────────────────────

    def _build_footer(self) -> None:
        T      = self._T
        bottom = self._panel(self)
        bottom.pack(fill="x")

        # progress row
        pr = ctk.CTkFrame(bottom, fg_color="transparent")
        pr.pack(fill="x", padx=12, pady=(6, 2))
        self._lbl(pr, "PROGRESS:", size=10).pack(side="left", padx=(0, 8))
        self.progress = ctk.CTkProgressBar(
            pr, fg_color=T["CARD"], progress_color=T["PRIMARY"],
            border_color=T["BORDER"], border_width=1, corner_radius=T.get("RADIUS", 0), height=14,
        )
        self.progress.pack(side="left", fill="x", expand=True)
        self.progress.set(0)

        # status row
        sr = ctk.CTkFrame(bottom, fg_color="transparent")
        sr.pack(fill="x", padx=12, pady=(0, 4))
        self.status_label = ctk.CTkLabel(sr, text="[*] System ready.",
                                         font=_F(11), text_color=T["PRIMARY"])
        self.status_label.pack(side="left")
        self.key_label = ctk.CTkLabel(sr, text="", font=_F(10),
                                      text_color=T["DIM"])
        self.key_label.pack(side="right")

        self._divider(bottom).pack(fill="x", padx=8)

        # AI bar
        from reconforge.ai.providers import AUTO, PROVIDER_CHOICES

        ar = ctk.CTkFrame(bottom, fg_color="transparent")
        ar.pack(fill="x", padx=12, pady=(4, 8))
        self._lbl(ar, "AI:", size=10, bold=True).pack(side="left", padx=(0, 6))

        # "auto" is the default and the only choice that walks every key the
        # user actually has. Naming a provider pins it first, but a dead or
        # absent key still falls back to the others.
        self.ai_provider_var = ctk.StringVar(value=AUTO)
        self.provider_menu = self._menu(
            ar, width=130,
            variable=self.ai_provider_var,
            values=PROVIDER_CHOICES,
        )
        self.provider_menu.pack(side="left", padx=(0, 6))

        self.ai_key_entry = self._entry(
            ar, placeholder_text="AI API key  (saved to .apikeys)", show="*", width=250,
        )
        self.ai_key_entry.pack(side="left", padx=4)

        self._btn(ar, "[ SAVE KEY ]", width=100,
                  command=self._save_ai_key).pack(side="left", padx=4)

        self.ask_entry = self._entry(ar,
                                     placeholder_text="Ask AI about last scan...")
        self.ask_entry.pack(side="left", expand=True, fill="x", padx=6)

        self._btn(ar, "[ ASK ]", width=80, accent=True,
                  command=self._ask_ai).pack(side="left")

    # ════════════════════════════════════════════ MODULE LIST (logic unchanged) ══

    def _effective_kind(self) -> str | None:
        kind = self.kind_var.get()
        if kind != "auto":
            return kind
        return detect_kind(self.target_entry.get().strip())

    def _refresh_modules(self) -> None:
        T    = self._T
        kind = self._effective_kind()
        for child in self.module_list.winfo_children():
            child.destroy()
        self.module_checks.clear()
        for meta in registry.all_modules():
            enabled  = kind is None or kind in meta.target_kinds
            key_note = ""
            if meta.requires_keys:
                ready    = all(self.keys.get(k) for k in meta.requires_keys)
                key_note = " [key]" if not ready else ""
            var   = ctk.BooleanVar(value=enabled)
            check = ctk.CTkCheckBox(
                self.module_list,
                text=f"{meta.id.split('.', 1)[1]}  ({meta.profile}{key_note})",
                variable=var,
                state="normal" if enabled else "disabled",
                command=self._sync_excluded,
                font=_F(10),
                text_color=T["PRIMARY"] if enabled else T["MID"],
                fg_color=T["PRIMARY"],
                hover_color=T["DIM"],
                border_color=T["BORDER"],
                checkmark_color=T["BG"],
                corner_radius=T.get("RADIUS", 0),
            )
            check.pack(anchor="w", padx=4, pady=1)
            self.module_checks[meta.id] = check

    def _sync_excluded(self) -> None:
        pass  # exclusion computed at scan time

    def _selected_module_ids(self) -> list[str]:
        return [mid for mid, box in self.module_checks.items() if box.get()]

    def _load_platform_rows(self) -> None:
        from reconforge.modules.username import load_platforms
        for p in load_platforms():
            self.plat_tree.insert("", "end", text=p["name"],
                                  values=(p["category"], p["url"]))

    # ════════════════════════════════════════════════ API KEYS (logic unchanged) ══

    _KEY_HELP = (
        ("SHODAN_API_KEY",     "Shodan",         "account.shodan.io"),
        ("VIRUSTOTAL_API_KEY", "VirusTotal",     "virustotal.com/gui/my-apikey"),
        ("HUNTER_API_KEY",     "Hunter.io",      "hunter.io/api-keys"),
        ("HIBP_API_KEY",       "HaveIBeenPwned", "haveibeenpwned.com/API/Key"),
        ("EMAILREP_API_KEY",   "EmailRep",       "emailrep.io"),
        ("NUMVERIFY_API_KEY",  "NumVerify",      "numverify.com"),
    )
    _AI_KEY_HELP = (
        ("OPENAI_API_KEY",     "OpenAI",        "platform.openai.com/api-keys"),
        ("ANTHROPIC_API_KEY",  "Anthropic",     "console.anthropic.com"),
        ("GEMINI_API_KEY",     "Google Gemini", "aistudio.google.com/apikey"),
        ("GROQ_API_KEY",       "Groq",          "console.groq.com/keys"),
        ("MISTRAL_API_KEY",    "Mistral",       "console.mistral.ai/api-keys"),
        ("OPENROUTER_API_KEY", "OpenRouter",    "openrouter.ai/keys"),
    )

    def _open_keys_dialog(self) -> None:
        """Modal editor for every service + AI key. Saves to .apikeys."""
        T   = self._T
        win = ctk.CTkToplevel(self)
        win.configure(fg_color=T["BG"])
        win.title("// API KEYS")
        win.geometry("660x640")
        win.transient(self)
        win.grab_set()

        ctk.CTkLabel(win, text="[ API KEY MANAGER ]",
                     font=_F(16, "bold"), text_color=T["PRIMARY"]
                     ).pack(anchor="w", padx=16, pady=(16, 2))
        ctk.CTkLabel(win,
                     text=f"  Saved to {config.KEY_FILE_NAME} — blank entry clears key.",
                     font=_F(10), text_color=T["DIM"]
                     ).pack(anchor="w", padx=16)
        ctk.CTkFrame(win, height=1, fg_color=T["BORDER"],
                     corner_radius=T.get("RADIUS", 0)).pack(fill="x", padx=12, pady=8)

        entries: dict[str, ctk.CTkEntry] = {}

        def add_group(title: str, rows, parent) -> None:
            ctk.CTkLabel(parent, text=f"// {title}", font=_F(11, "bold"),
                         text_color=T["AMBER"]).pack(anchor="w", padx=8, pady=(10, 4))
            for key_name, label, where in rows:
                row = ctk.CTkFrame(parent, fg_color="transparent")
                row.pack(fill="x", padx=8, pady=3)
                ctk.CTkLabel(row, text=label, width=150, anchor="w",
                             font=_F(11), text_color=T["WHITE"]).pack(side="left")
                e = ctk.CTkEntry(row, show="*", width=290,
                                 fg_color=T["CARD"], border_color=T["BORDER"],
                                 text_color=T["PRIMARY"], font=_F(11), corner_radius=T.get("RADIUS", 0))
                e.insert(0, self.keys.get(key_name, ""))
                e.pack(side="left", padx=6)
                entries[key_name] = e
                ctk.CTkButton(row, text="?", width=30,
                              fg_color=T["GRAY"], hover_color=T["GRAY2"],
                              text_color=T["DIM"], font=_F(11, "bold"),
                              corner_radius=T.get("RADIUS", 0), border_width=1,
                              border_color=T["BORDER"],
                              command=lambda w=where: self._open_url(f"https://{w}")
                              ).pack(side="left")

        scf = ctk.CTkScrollableFrame(win, fg_color=T["PANEL"],
                                     scrollbar_button_color=T["GRAY"],
                                     scrollbar_button_hover_color=T["GRAY2"])
        scf.pack(fill="both", expand=True, padx=12, pady=4)
        add_group("Recon services",                    self._KEY_HELP,    scf)
        add_group("AI providers (bring your own key)", self._AI_KEY_HELP, scf)

        def save() -> None:
            updates = {k: e.get().strip() for k, e in entries.items()}
            config.save_keys(updates)
            self.keys = config.load_keys()
            self._refresh_key_status()
            win.destroy()
            messagebox.showinfo("ReconForge", "Keys saved.")

        ctk.CTkFrame(win, height=1, fg_color=T["BORDER"],
                     corner_radius=T.get("RADIUS", 0)).pack(fill="x", padx=12)
        br = ctk.CTkFrame(win, fg_color="transparent")
        br.pack(fill="x", padx=16, pady=10)
        ctk.CTkButton(br, text="[ SAVE ]", width=110,
                      fg_color=T["PRIMARY"], hover_color=T["DIM"], text_color=T["BG"],
                      font=_F(11, "bold"), corner_radius=T.get("RADIUS", 0),
                      border_width=1, border_color=T["BORDER"],
                      command=save).pack(side="right", padx=4)
        ctk.CTkButton(br, text="[ CANCEL ]", width=110,
                      fg_color=T["GRAY"], hover_color=T["GRAY2"], text_color=T["DIM"],
                      font=_F(11, "bold"), corner_radius=T.get("RADIUS", 0),
                      border_width=1, border_color=T["BORDER"],
                      command=win.destroy).pack(side="right")

    def _refresh_key_status(self) -> None:
        configured = config.key_count(self.keys)
        self.key_label.configure(
            text=f"keys: {configured}/{len(config.API_KEY_NAMES)}  ({config.KEY_FILE_NAME})")
        self._refresh_modules()

    # ════════════════════════════════════════════════════ SCAN ACTIONS (unchanged) ══

    def start_scan(self) -> None:
        if self.scanning:
            return
        raw = self.target_entry.get().strip()
        if not raw:
            messagebox.showerror("ReconForge", "Enter a target first.")
            return
        kind = None if self.kind_var.get() == "auto" else self.kind_var.get()
        try:
            target = parse_target(raw, kind)
        except TargetError as exc:
            messagebox.showerror("ReconForge", str(exc))
            return

        profile = "active" if self.profile_var.get() == "Active" else "passive"
        if profile == "active":
            ok = messagebox.askyesno(
                "Active scan - authorization required",
                "Active modules send traffic directly to the target "
                "(ports, directories, SMTP).\n\n"
                "Only proceed if you are authorized to test this asset.\n"
                "Proceed?")
            if not ok:
                return

        selected = self._selected_module_ids()

        self.scanning = True
        self.scan_btn.configure(state="disabled", text="[ SCANNING... ]")
        self.log_clear()
        self.tree_delete()
        self.result       = None
        self.module_done  = 0
        self.module_total = 0
        self.progress.set(0)

        threading.Thread(
            target=self._scan_worker,
            args=(target, profile, selected, self.ai_var.get(),
                  self.provider_menu.get()),
            daemon=True,
        ).start()

    def _scan_worker(self, target, profile: str, module_ids: list[str],
                     ai_enabled: bool, provider: str) -> None:
        from reconforge.core import engine
        from reconforge.core.cache import ResponseCache
        from reconforge.core.context import ScanContext
        from reconforge.core.events import EventBus
        from reconforge.reporting import output_directory, write_all

        events = EventBus()
        events.subscribe(lambda e: self.events.put(e))
        ctx = ScanContext(
            keys=self.keys,
            events=events,
            cache=ResponseCache(Path.home() / ".cache" / "reconforge"),
        )
        try:
            self.events.put({"type": "log", "data": {
                "level": "info",
                "message": f"scanning {target} profile={profile}"}})
            result = engine.run_scan(
                target, ctx, profile=profile,
                include_ids=module_ids,
            )
            if ai_enabled:
                self.events.put({"type": "log", "data": {
                    "level": "info", "message": "running AI analysis..."}})
                from reconforge.ai import analyze
                from reconforge.ai.providers import AIError, provider_chain
                try:
                    chain      = provider_chain(provider, ctx)
                    result.ai  = analyze.run_ai(
                        {"summarize": True, "correlate": True, "suggest": True},
                        chain, ctx, result)
                except AIError as exc:
                    self.events.put({"type": "log", "data": {
                        "level": "warn", "message": f"AI skipped: {exc}"}})
            directory = output_directory(None, result)
            files     = write_all(result, directory)
            self.events.put({"type": "scan_done",
                             "data": {"result": result, "dir": str(directory),
                                      "files": [str(f) for f in files]}})
        except Exception as exc:  # surface worker errors in the log pane
            self.events.put({"type": "log", "data": {
                "level": "error", "message": f"scan failed: {exc}"}})
            self.events.put({"type": "scan_done", "data": {}})

    # ════════════════════════════════════════════════════ EVENT DRAIN (unchanged) ══

    def _poll_events(self) -> None:
        """Drain the scan-thread queue and render. Never dies: an exception
        here used to silently kill all future progress/log output."""
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            try:
                self._handle_event(event)
            except Exception as exc:  # noqa: BLE001 - keep the loop alive
                self.log_write(f"  ! event error: {exc}")
        self.after(100, self._poll_events)

    def _handle_event(self, event) -> None:
        """Accept an Event dataclass or a plain dict and normalize both."""
        etype = event.type if hasattr(event, "type") else event.get("type")
        data  = (event.data if hasattr(event, "data") else event.get("data")) or {}

        if etype == "scan_started":
            self.module_total = int(data.get("total_modules") or 0)
            self.module_done  = 0
            self.progress.set(0)
            self.status_label.configure(
                text=f"[*] 0/{self.module_total} modules · {flavor_for('scan.start')}")
        elif etype == "module_started":
            current = self.module_done + 1
            self.status_label.configure(
                text=f"[>] {current}/{self.module_total} · "
                     f"{flavor_for(data.get('module_id', ''))}")
            self.log_write(f"[>] {data.get('module_id')}")
        elif etype == "module_finished":
            self.module_done += 1
            if self.module_total:
                self.progress.set(self.module_done / max(self.module_total, 1))
            self.status_label.configure(
                text=f"[*] {self.module_done}/{self.module_total} · collating evidence")
            status = data.get("status", "?")
            mark   = {"ok": "+", "skipped": "~", "error": "x",
                      "timeout": "x"}.get(status, "?")
            self.log_write(
                f"  [{mark}] {status} ({data.get('duration_s', 0):.1f}s)"
                + (f" — {data.get('error')}" if data.get("error") else ""))
            self.tree.insert("", "end", text=data.get("module_id"),
                             values=(status, f"{data.get('duration_s', 0):.1f}s",
                                     data.get("error") or
                                     f"{data.get('findings', 0)} finding(s)"))
        elif etype == "log":
            level  = data.get("level", "info")
            prefix = {"warn": "[!]", "error": "[x]", "success": "[+]"}.get(level, "   ")
            self.log_write(f"{prefix} {data.get('message')}")
        elif etype == "finding":
            self.log_write(f"  [FIND] >> {data.get('message')}")
        elif etype == "scan_done":
            self._finish_scan(data)

    def _finish_scan(self, data: dict) -> None:
        T             = self._T
        self.scanning = False
        self.scan_btn.configure(state="normal", text="[ SCAN ]",
                                fg_color=T["PRIMARY"], text_color=T["BG"])
        if not data:
            self.status_label.configure(text="[x] Scan failed — see Log tab.")
            return
        self.result     = data["result"]
        self.report_dir = Path(data["dir"])
        self.progress.set(1)
        self.status_label.configure(
            text=f"[+] Done: {self.result.ok_count} ok  "
                 f"{self.result.skipped_count} skipped  "
                 f"{self.result.error_count} errors  "
                 f"{len(self.result.findings)} findings")
        self.report_label.configure(
            text=f"  [+] Output: {self.report_dir}",
            text_color=T["PRIMARY"])
        self.log_write("")
        self.log_write("═" * 62)
        self.log_write(
            f"  SCAN COMPLETE  |  ok:{self.result.ok_count}  "
            f"skipped:{self.result.skipped_count}  "
            f"errors:{self.result.error_count}  "
            f"findings:{len(self.result.findings)}"
        )
        self.log_write("═" * 62)
        self.log_write("  reports: " + ", ".join(Path(f).name for f in data["files"]))
        if self.result.findings:
            for finding in self.result.findings:
                self.tree.insert("", "end", text="FINDING",
                                 values=("info", "", finding))
            self._switch_tab("RESULTS")
        else:
            self._switch_tab("LOG")
        if self.result.ai:
            for title, body in self.result.ai.items():
                self.log_write(f"\n=== AI: {title} ===\n{body}")

    # ══════════════════════════════════════════════════════════ HELPERS (unchanged) ══

    def log_write(self, text: str) -> None:
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def log_clear(self) -> None:
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def tree_delete(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.data_box.configure(state="normal")
        self.data_box.delete("1.0", "end")
        self.data_box.insert("1.0", "// Select a module to inspect its JSON output.")
        self.data_box.configure(state="disabled")

    def _show_module_data(self, _event=None) -> None:
        if not self.result:
            return
        selection = self.tree.selection()
        if not selection:
            return
        module_id = self.tree.item(selection[0], "text")
        mod       = self.result.modules.get(module_id)
        payload   = json.dumps(mod.to_dict() if mod else {}, indent=2,
                               ensure_ascii=False, default=str)
        self.data_box.configure(state="normal")
        self.data_box.delete("1.0", "end")
        self.data_box.insert("1.0", payload[:12000])
        self.data_box.configure(state="disabled")

    def _save_ai_key(self) -> None:
        from reconforge.ai.providers import AUTO

        choice = self.provider_menu.get().strip().lower()
        if choice == AUTO:
            messagebox.showerror(
                "ReconForge",
                "Pick the provider this key belongs to first, then save it.")
            return
        provider = choice.upper()
        key_name = {"OLLAMA": None}.get(
            provider,
            {"OPENAI":      "OPENAI_API_KEY",
             "ANTHROPIC":   "ANTHROPIC_API_KEY",
             "GEMINI":      "GEMINI_API_KEY",
             "GROQ":        "GROQ_API_KEY",
             "MISTRAL":     "MISTRAL_API_KEY",
             "OPENROUTER":  "OPENROUTER_API_KEY"}.get(provider),
        )
        value = self.ai_key_entry.get().strip()
        if not key_name:
            messagebox.showinfo("ReconForge", "Ollama runs locally - no key needed.")
            return
        if not value:
            messagebox.showerror("ReconForge", "Paste a key first.")
            return
        config.save_keys({key_name: value})
        self.keys = config.load_keys()
        self.ai_key_entry.delete(0, "end")
        self._refresh_key_status()
        messagebox.showinfo("ReconForge", f"{key_name} saved to {config.KEY_FILE_NAME}")

    def _ask_ai(self) -> None:
        question = self.ask_entry.get().strip()
        if not question or not self.result:
            messagebox.showinfo("ReconForge",
                                "Run a scan first, then ask a question.")
            return
        from reconforge.ai import analyze
        from reconforge.ai.providers import AIError, provider_chain
        from reconforge.core.context import ScanContext

        def worker() -> None:
            try:
                ctx    = ScanContext(keys=self.keys)
                chain  = provider_chain(self.provider_menu.get(), ctx)
                answer = analyze.ask(chain, ctx, self.result, question)
                self.events.put({"type": "log", "data": {
                    "level": "info",
                    "message": f"\nQ: {question}\nA: {answer}"}})
            except AIError as exc:
                self.events.put({"type": "log", "data": {
                    "level": "warn", "message": f"AI: {exc}"}})

        self.ask_entry.delete(0, "end")
        threading.Thread(target=worker, daemon=True).start()

    def _open_url(self, url: str) -> None:
        import webbrowser
        webbrowser.open(url)

    def _open_folder(self) -> None:
        if not self.report_dir:
            messagebox.showinfo("ReconForge", "Run a scan first.")
            return
        path = str(self.report_dir)
        if sys.platform == "win32":
            subprocess.Popen(["explorer", path])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])

    def _copy_summary(self) -> None:
        if not self.result:
            messagebox.showinfo("ReconForge", "Run a scan first.")
            return
        lines = [
            f"ReconForge: {self.result.target.value} "
            f"({self.result.target.kind}, {self.result.profile})",
            f"findings: {len(self.result.findings)}",
            *[f"- {f}" for f in self.result.findings[:20]],
        ]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self.status_label.configure(text="[+] Summary copied to clipboard.")


# ══════════════════════════════════════════════════════════════════════ ENTRY ══

def main() -> None:
    config.load_keys()      # first run: generates .apikeys template
    app = ReconForgeApp()
    app.mainloop()


if __name__ == "__main__":
    main()
