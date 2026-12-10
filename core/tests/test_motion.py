"""The shell's motion and interaction rules, in a real browser: a pulse confirms what succeeded, a control's label crossfades,
new content is revealed through a mask, an opened detail expands from its summary, a strip's end gives like a rubber band,
the primary action is the big target and a destructive one is set apart. With reduced motion nothing moves."""
import pytest

from acxelin_core import shell

sync = pytest.importorskip("playwright.sync_api")

PAGE = """<!doctype html><html><head><style>/*SHELL*/</style></head><body><main>
<p class="msg" id="msg" role="alert"></p>
<div class="row"><button class="btn" id="go">Issue certificate</button><button class="btn quiet small" id="copy">Copy</button>
<button class="btn small danger destructive" id="rm">Revoke</button></div>
<details id="more"><summary>More options</summary><div id="inside">Rarely used</div></details>
<div class="scroll" id="strip" style="width:200px"><table style="width:900px"><tr><td>wide</td></tr></table></div>
<div id="out"></div>
</main><script>
</script></body></html>"""


@pytest.fixture(scope="module")
def browser():
    with sync.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"no Playwright browser: {e}")
        yield b
        b.close()


def open_page(browser, motion):
    page = browser.new_page(reduced_motion=motion)
    page.set_content(shell.render(PAGE).decode())
    return page


def running(page, selector):
    return page.evaluate(f"document.querySelector('{selector}').getAnimations({{subtree: true}}).length")


def test_success_pulses_the_label_crossfades_and_new_content_is_revealed(browser):
    page = open_page(browser, "no-preference")
    page.evaluate("acxMotion.pulse(document.querySelector('#copy')); acxMotion.swap(document.querySelector('#copy'), 'Copied')")
    assert page.evaluate("document.querySelector('#copy').classList.contains('acx-pulse')")
    assert running(page, "#copy") >= 1
    page.wait_for_function("document.querySelector('#copy').textContent === 'Copied'")
    page.evaluate("document.querySelector('#msg').textContent = 'The two passphrases are different.'")
    assert running(page, "#msg") == 1
    page.evaluate("const r = document.createElement('div'); r.className = 'result'; r.innerHTML = '<p class=\"ok-msg\">Issued web.</p>'; document.querySelector('#out').append(r)")
    assert running(page, ".result") >= 1 and page.evaluate("document.querySelector('.result').classList.contains('acx-pulse')")
    page.click("#more summary")
    assert page.evaluate("getComputedStyle(document.querySelector('#inside')).animationName") == "acx-open"
    page.close()


def test_a_strip_gives_past_its_end_and_springs_back(browser):
    page = open_page(browser, "no-preference")
    page.evaluate("acxMotion.band(document.querySelector('#strip'), -40)")
    assert running(page, "#strip") == 1, "at the start, pulling further left bands"
    page.wait_for_function("!document.querySelector('#strip').dataset.band")
    page.evaluate("document.querySelector('#strip').scrollLeft = 300; acxMotion.band(document.querySelector('#strip'), -40)")
    assert running(page, "#strip") == 0, "in the middle of the strip it simply scrolls"
    page.close()


def test_the_primary_action_is_the_big_target_and_the_destructive_one_is_apart(browser):
    page = open_page(browser, "no-preference")
    box = lambda s: page.locator(s).bounding_box()  # noqa: E731
    assert box("#go")["height"] >= 44 and box("#copy")["height"] < box("#go")["height"]
    assert box("#rm")["x"] - (box("#copy")["x"] + box("#copy")["width"]) >= 20, "Revoke sits apart from Copy"
    page.close()


def test_nothing_moves_with_reduced_motion(browser):
    page = open_page(browser, "reduce")
    page.evaluate("acxMotion.pulse(document.querySelector('#copy')); acxMotion.swap(document.querySelector('#copy'), 'Copied')")
    assert page.evaluate("document.querySelector('#copy').textContent") == "Copied"
    page.evaluate("document.querySelector('#msg').textContent = 'Refused.'; acxMotion.band(document.querySelector('#strip'), -40)")
    page.click("#more summary")
    assert page.evaluate("document.getAnimations().length") == 0
    assert page.evaluate("getComputedStyle(document.querySelector('#inside')).animationName") == "none"
    page.close()
