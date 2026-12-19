"""Opt-in browser exercise using a temporary local Nexus and ephemeral keys."""
import base64
import os
import tempfile
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

from playwright.sync_api import expect, sync_playwright
from stellar_sdk import Keypair

from services.nexus.api import LocalHandler, Nexus


def exercise(browser, origin, width):
    context = browser.new_context(viewport={"width": width, "height": 900})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(5000)
    page.goto(origin + "/studio/agents")
    key = Keypair.random()
    page.fill('[name=account]', key.public_key)
    page.locator('[name=account]').press('Enter')
    page.wait_for_selector('#message:visible')
    message = page.inner_text('#message')
    assert origin in message and key.public_key in message
    signature = base64.b64encode(key.sign_message(message)).decode()
    page.fill('[name=signature]', signature)
    page.locator('[name=signature]').press('Enter')
    page.wait_for_selector('#workspace:visible')
    page.wait_for_selector('main:not([inert])')
    expect(page.locator('#notice')).to_be_focused()
    page.fill('#newOrg input', 'Quality lab')
    page.click('#newOrg button')
    page.fill('#register [name=title]', 'Atlas <b>reviewer</b>')
    page.fill('[name=runtime]', Keypair.random().public_key)
    page.click('#register button')
    expect(page.locator('article h3')).to_have_text('Atlas <b>reviewer</b>')
    expect(page.locator('#notice')).to_be_focused()
    expect(page.locator('#notice')).to_have_text('Agent registered.')
    page.reload()
    expect(page.locator('article small')).to_have_text('active · v1')
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    # Seed an editor using the same authenticated browser and live Nexus API.
    editor = Keypair.random().public_key
    status = page.evaluate('''async account => {
      const session = await (await fetch('/v1/session')).json();
      const org = document.querySelector('#org').value;
      return (await fetch('/v1/organizations/' + org + '/members/' + account, {
        method: 'PUT', headers: {'Content-Type': 'application/json', 'X-Nexus-CSRF': session.csrf_token},
        body: JSON.stringify({role: 'editor'})
      })).status;
    }''', editor)
    assert status == 200
    stale = page.context.new_page()
    stale.goto(origin + '/studio/agents')
    expect(stale.locator('article small')).to_have_text('active · v1')
    stale.click('summary')
    stale.fill('details [name=name]', 'Outdated change')
    page.on('dialog', lambda dialog: dialog.accept())
    page.click('summary')
    page.fill('details [name=name]', 'Atlas reviewer')
    page.get_by_text('Save changes').click()
    expect(page.locator('article small')).to_have_text('active · v2')
    page.click('summary')
    stale.get_by_text('Save changes').click()
    expect(stale.locator('#notice')).to_contain_text('Refresh to load current records')
    expect(stale.locator('#notice')).to_be_focused()
    expect(stale.locator('article')).to_have_count(0)
    stale.click('#reload')
    expect(stale.locator('article h3')).to_have_text('Atlas reviewer')
    stale.close()
    runtime = Keypair.random().public_key
    page.fill('details [name=declared_runtime_account]', runtime)
    page.get_by_text('Rotate key').click()
    expect(page.locator('article small')).to_have_text('active · v3')
    expect(page.locator('article')).to_contain_text(runtime)
    page.click('summary')
    page.fill('details [name=owner_account]', editor)
    page.get_by_text('Transfer ownership').click()
    expect(page.locator('article small')).to_have_text('active · v4')
    expect(page.locator('article')).to_contain_text(editor)
    page.get_by_text('Revoke record', exact=True).click()
    expect(page.locator('article small')).to_have_text('revoked · v5')
    page.get_by_text('View history').click()
    expect(page.locator('article li')).to_have_count(5)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    screenshot_dir = os.environ.get('STUDIO_SCREENSHOT_DIR')
    if screenshot_dir:
        destination = Path(screenshot_dir)
        destination.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(destination / f'agents-{width}.png'), full_page=True)
    first = page.input_value('#org')
    page.fill('#newOrg input', 'Separate lab')
    page.click('#newOrg button')
    expect(page.locator('#records')).to_have_text('No agents registered yet.')
    expect(page.locator('article')).to_have_count(0)
    page.select_option('#org', first)
    expect(page.locator('article small')).to_have_text('revoked · v5')
    page.click('#logout')
    expect(page.locator('#login')).to_be_visible()
    expect(page.locator('#notice')).to_be_focused()
    expect(page.locator('article')).to_have_count(0)
    assert not errors, errors
    context.close()


def main():
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        with make_server('127.0.0.1', 0, None, handler_class=LocalHandler) as server:
            origin = f'http://127.0.0.1:{server.server_port}'
            server.set_app(Nexus(Path(tmp) / 'test.db', origin))
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                browser = pw.chromium.launch(
                    executable_path=os.environ.get('PLAYWRIGHT_CHROMIUM_EXECUTABLE') or None
                )
                for width in (390, 1280):
                    exercise(browser, origin, width)
                    print(f'Agent lifecycle passed at {width}px')
                browser.close()
            finally:
                server.shutdown()
                worker.join()


if __name__ == '__main__':
    main()
