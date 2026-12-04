"""Use normal browser authentication on our fresh, isolated Free v5.3 panel."""

import asyncio
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import traceback
from urllib.parse import urljoin, urlsplit

import ddddocr
from playwright.async_api import async_playwright


ROOT = "http://127.0.0.1:32080"
OUTPUT = Path("/evidence")


def local_url(address):
    parsed = urlsplit(address)
    return parsed.scheme == "http" and parsed.netloc == "127.0.0.1:32080"


async def restrict_request(route):
    if local_url(route.request.url):
        await route.continue_()
    else:
        await route.abort()


def ready():
    with closing(http.client.HTTPConnection("127.0.0.1", 32080, timeout=5)) as conn:
        conn.request("GET", "/login/index")
        response = conn.getresponse()
        return response.status == 200 and b"/login/captcha" in response.read(262144)


async def capture(page, name):
    (OUTPUT / (name + ".html")).write_text(await page.content())
    await page.screenshot(path=str(OUTPUT / (name + ".png")), full_page=True)
    structure = await page.evaluate("""() => ({
      url: location.href,
      links: Array.from(document.querySelectorAll('a[href]'), a => ({text:a.innerText, href:a.getAttribute('href')})),
      forms: Array.from(document.forms, f => ({action:f.action, method:f.method,
        fields:Array.from(f.elements, e => ({name:e.name, type:e.type, id:e.id})),
        buttons:Array.from(f.querySelectorAll('button'), b => ({text:b.innerText, onclick:b.getAttribute('onclick')}))}))
    })""")
    (OUTPUT / (name + ".json")).write_text(json.dumps(structure, ensure_ascii=False))
    return structure


async def inspect():
    result = {"application": "free-v53", "authenticated": False, "protected_view": False,
              "anonymous_rejected": False, "normal_captcha_login": False}
    stage = "initialize"
    process = None
    with tempfile.TemporaryDirectory() as work:
        config = Path(work) / "config"
        config.mkdir(mode=0o700)
        try:
            with (OUTPUT / "panel.log").open("wb") as log:
                process = subprocess.Popen(["/suite/free-panel"], cwd=work,
                                           env={**os.environ, "GPA_CFG_DIR": str(config)},
                                           stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
                for delay in (30, 60):
                    await asyncio.sleep(delay)
                    if process.poll() is not None:
                        raise RuntimeError("panel-exited")
                    try:
                        if await asyncio.to_thread(ready):
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                else:
                    raise RuntimeError("panel-not-ready")
                stage = "browser"
                ocr = ddddocr.DdddOcr(show_ad=False)
                async with async_playwright() as playwright:
                    browser = await playwright.chromium.launch()
                    context = await browser.new_context(record_har_path=str(OUTPUT / "browser.har"), service_workers="block")
                    await context.route("**/*", restrict_request)
                    context.set_default_timeout(15000)
                    page = await context.new_page()
                    try:
                        stage = "normal-login"
                        await page.goto(ROOT + "/login/index", wait_until="networkidle")
                        await capture(page, "login")
                        accepted = None
                        for attempt in range(2):
                            if attempt:
                                await asyncio.sleep(30)
                                async with page.expect_response(lambda r: urlsplit(r.url).path == "/login/captcha"):
                                    await page.locator("img#captcha").click()
                            await page.locator("#username").fill("root")
                            await page.locator("#password").fill("123")
                            await page.wait_for_function("document.querySelector('img#captcha').complete && document.querySelector('img#captcha').naturalWidth > 0")
                            png = await page.locator("img#captcha").screenshot()
                            (OUTPUT / f"captcha-{attempt}.png").write_bytes(png)
                            answer = ocr.classification(png).strip()
                            if not answer or len(answer) > 12:
                                continue
                            await page.locator('input[name="captcha"]').fill(answer)
                            async with page.expect_response(lambda r: r.request.method == "POST" and urlsplit(r.url).path == "/login/index") as response:
                                await page.locator("#submit").click()
                            reply = await response.value
                            payload = await reply.json()
                            (OUTPUT / f"login-result-{attempt}.json").write_text(json.dumps(payload))
                            if reply.status == 200 and payload.get("code") == 1:
                                accepted = payload
                                break
                        if accepted is None:
                            raise RuntimeError("normal-login-not-accepted")
                        result["normal_captcha_login"] = True
                        await page.wait_for_url(re.compile(re.escape(ROOT) + r"/(?!login/index(?:[/?#]|$))"), wait_until="domcontentloaded")
                        result["authenticated"] = True
                        stage = "protected-view"
                        structure = await capture(page, "authenticated")
                        result["protected_view"] = await page.locator("#username").count() == 0
                        if not result["protected_view"]:
                            raise RuntimeError("redirect-did-not-produce-authenticated-view")
                        protected = page.url
                        if not local_url(protected):
                            raise RuntimeError("nonlocal-authenticated-view")
                        authenticated = await context.request.get(protected, max_redirects=0)
                        if authenticated.status != 200:
                            raise RuntimeError("authenticated-request-not-accepted")
                        (OUTPUT / "authenticated-request.html").write_text(await authenticated.text())
                        result["authenticated_request"] = True
                        anonymous = await browser.new_context()
                        try:
                            denied = await anonymous.request.get(protected, max_redirects=0)
                            redirect = urljoin(protected, denied.headers.get("location", ""))
                            result["anonymous_rejected"] = denied.status in (301, 302, 303, 307, 308) and local_url(redirect) and urlsplit(redirect).path.rstrip("/") == "/login/index"
                            (OUTPUT / "anonymous-result.json").write_text(json.dumps({"status": denied.status, "url": denied.url}))
                            if not result["anonymous_rejected"]:
                                raise RuntimeError("anonymous-protected-view-not-rejected")
                        finally:
                            await anonymous.close()

                        stage = "management-surfaces"
                        queue = []
                        for link in structure["links"]:
                            parsed = urlsplit(link["href"] or "")
                            if not parsed.scheme and not parsed.netloc and parsed.path.startswith("/"):
                                if parsed.path.rstrip("/").endswith("/index") and any(word in parsed.path for word in ("server", "bridge", "service")):
                                    if link["href"] not in queue:
                                        queue.append(link["href"])
                        observed = []
                        creation_forms = 0
                        for index, href in enumerate(queue[:8]):
                            await page.goto(ROOT + href, wait_until="domcontentloaded")
                            view = await capture(page, f"management-{index}")
                            observed.append(href)
                            additions = []
                            for link in view["links"]:
                                parsed = urlsplit(link["href"] or "")
                                if not parsed.scheme and not parsed.netloc and parsed.path.startswith("/") and parsed.path.rstrip("/").endswith(("/add", "/edit")):
                                    if link["href"] not in additions:
                                        additions.append(link["href"])
                            for form_index, target in enumerate(additions[:3]):
                                await page.goto(ROOT + target, wait_until="domcontentloaded")
                                form = await capture(page, f"management-{index}-form-{form_index}")
                                if urlsplit(target).path.rstrip("/").endswith("/add") and any(f["fields"] for f in form["forms"]):
                                    creation_forms += 1
                        result["management_views"] = len(observed)
                        result["creation_forms"] = creation_forms
                        (OUTPUT / "management-paths.json").write_text(json.dumps(observed))
                        await context.storage_state(path=str(OUTPUT / "real-session.json"))
                        if not observed or not creation_forms:
                            raise RuntimeError("mapping-creation-surface-not-observed")
                        stage = "complete"
                    finally:
                        await context.close()
                        await browser.close()
        except Exception:
            (OUTPUT / "observer-error.txt").write_text(traceback.format_exc())
            result["error"] = "normal-login-observation-incomplete"
        finally:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.to_thread(process.wait, timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    await asyncio.to_thread(process.wait, timeout=5)
    result["stage"] = stage
    versions = Path("/python-versions.txt")
    if versions.is_file():
        (OUTPUT / "python-versions.txt").write_text(versions.read_text())
    (OUTPUT / "verdict.json").write_text(json.dumps(result, sort_keys=True))
    print(json.dumps(result, sort_keys=True), flush=True)
    return int(stage != "complete")


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(asyncio.run(inspect()))
