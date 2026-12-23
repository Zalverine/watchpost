// Presses a demo attack, blocks it, and checks that it goes quiet. Uses the Chrome that is already installed.
import { chromium } from 'playwright-core';

const url = process.env.WATCHPOST_URL ?? 'http://localhost:5080';
for (let n = 0; ; n++) {
  try { if ((await fetch(url)).ok) break; } catch { }
  if (n > 60) throw new Error('The app did not start');
  await new Promise(r => setTimeout(r, 1000));
}
const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH, args: ['--no-sandbox', '--headless=new'] } : { channel: 'chrome' });
const page = await browser.newPage();
const errors = [];
page.on('pageerror', e => errors.push(String(e)));
await page.goto(url);
await page.waitForTimeout(2000); // the page becomes interactive once its connection is up
for (const name of ['Talks to the AI', 'SSH brute force']) await page.getByRole('button', { name }).click();
await page.getByText('Instructions planted in the log').first().waitFor();
await page.getByRole('link', { name: /SSH password guessing/ }).click();
await page.getByText('This source is still active.').waitFor();
await page.getByRole('button', { name: 'Block it' }).click();
await page.getByText('Approved (dry run, firewall not touched)').waitFor();
await page.getByText(/Nothing from this source for/).waitFor({ timeout: 40_000 });
await browser.close();
if (errors.length) throw new Error(errors.join('\n'));
console.log(`The demo works on ${process.platform}: attack found, blocked, and quiet.`);
