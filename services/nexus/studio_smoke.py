"""Opt-in browser exercise using a temporary local Nexus and ephemeral keys."""
import base64
import tempfile
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

from playwright.sync_api import expect, sync_playwright
from stellar_sdk import Keypair

from services.nexus.api import LocalHandler, Nexus


def exercise(browser, origin, width):
    page = browser.new_page(viewport={"width": width, "height": 900})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(5000)
    page.goto(origin + "/studio/agents")
    key = Keypair.random()
    page.fill('[name=account]', key.public_key)
    page.click('#challenge button')
    page.wait_for_selector('#message:visible')
    message = page.inner_text('#message')
    assert origin in message and key.public_key in message
    signature = base64.b64encode(key.sign_message(message)).decode()
    page.fill('[name=signature]', signature)
    page.click('#exchange button')
    page.fill('#newOrg input', 'Quality lab')
    page.click('#newOrg button')
    page.fill('#register [name=title]', 'Atlas <b>reviewer</b>')
    page.fill('[name=runtime]', Keypair.random().public_key)
    page.click('#register button')
    expect(page.locator('article h3')).to_have_text('Atlas <b>reviewer</b>')
    page.reload()
    expect(page.locator('article small')).to_have_text('active · v1')
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.once('dialog', lambda dialog: dialog.accept())
    page.get_by_text('Revoke record', exact=True).click()
    expect(page.locator('article small')).to_have_text('revoked · v2')
    page.get_by_text('View history').click()
    expect(page.locator('article li')).to_have_count(2)
    page.click('#logout')
    expect(page.locator('#login')).to_be_visible()
    expect(page.locator('article')).to_have_count(0)
    assert not errors, errors
    page.close()


def main():
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        with make_server('127.0.0.1', 0, None, handler_class=LocalHandler) as server:
            origin = f'http://127.0.0.1:{server.server_port}'
            server.set_app(Nexus(Path(tmp) / 'test.db', origin))
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                browser = pw.chromium.launch()
                for width in (390, 1280):
                    exercise(browser, origin, width)
                    print(f'Agent lifecycle passed at {width}px')
                browser.close()
            finally:
                server.shutdown()
                worker.join()


if __name__ == '__main__':
    main()
