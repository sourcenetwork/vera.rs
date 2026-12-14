"""Record the standalone replays with Chrome, Playwright and Pillow."""
from io import BytesIO
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent


def record(browser, name, slider, bottom, seconds):
    page = browser.new_page(viewport={"width": 1080, "height": 1400})
    page.goto((HERE / f"{name}.html").as_uri())
    page.wait_for_selector("article")
    height = round(page.locator(bottom).evaluate("e => e.getBoundingClientRect().bottom")) + 16
    frames = []
    for i in range(seconds * 10 + 1):
        page.locator(slider).evaluate("""(input, value) => {
            input.value = value;
            input.dispatchEvent(new Event('input'));
        }""", round(i * 100 / seconds))
        png = page.screenshot(clip={"x": 0, "y": 0, "width": 1080, "height": height})
        frame = Image.open(BytesIO(png)).convert("RGB")
        if not frames:
            palette = frame.quantize(colors=256)
        frames.append(frame.quantize(palette=palette, dither=Image.Dither.NONE))
    page.close()
    frames[0].save(HERE / f"{name}.gif", save_all=True, append_images=frames[1:],
                   loop=0, duration=[100] * (len(frames) - 1) + [1800], optimize=True)


if __name__ == "__main__":
    with sync_playwright() as playwright:
        chrome = playwright.chromium.launch(channel="chrome")
        record(chrome, "index", "#seek", "footer", 7)
        record(chrome, "cluster", "#time", "section", 7)
        chrome.close()
