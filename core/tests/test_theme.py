"""Every console can be light or dark whatever the system says: Settings > Theme (Automatic, Light, Dark). The choice is a
display preference in localStorage; sign-in stays in sessionStorage (CLAUDE.md rule 7)."""
from acxelin_core import shell


def test_a_chosen_theme_wins_over_the_system_setting():
    css, _, js = shell._parts()
    assert ":root:not([data-theme=light])" in css, "the system's dark mode no longer forces dark"
    assert ':root[data-theme=dark]{color-scheme:dark;' in css, "dark can be chosen on a light system"
    assert 'localStorage.getItem("acx-theme")' in js and "documentEl" in js


def test_the_theme_control_offers_three_choices_and_no_secret_is_stored():
    js = shell._parts()[2]
    for word in ("Automatic", "Light", "Dark"):
        assert word in js
    assert "localStorage.setItem(\"acx-theme\"" in js and "token" not in js.split("acxTheme", 1)[1]
