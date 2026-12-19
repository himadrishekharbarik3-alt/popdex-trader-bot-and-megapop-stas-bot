'use strict';

/**
 * Telegram alerts for the anti-scam guard (optional - off unless TELEGRAM_BOT_TOKEN is set).
 *
 * Telegram bots cannot message someone by @username. Each team member opens the Telegram bot
 * once and presses Start; the bot checks their @username against TELEGRAM_TEAM_USERNAMES,
 * remembers their chat and sends them alerts from then on.
 *
 * Env:
 *   TELEGRAM_BOT_TOKEN         from @BotFather (keep it in Railway Variables only)
 *   TELEGRAM_TEAM_USERNAMES    comma list of allowed @usernames, e.g. alice,bob
 *   TELEGRAM_CHAT_IDS          optional comma list of chat IDs that always get alerts
 *   TELEGRAM_STORE_PATH        where registered chats are saved (use a Railway Volume path to keep them across deploys)
 */

const fs = require('fs');
const path = require('path');
const axios = require('axios');

const csv = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);
const norm = (u) => String(u || '').trim().replace(/^@/, '').toLowerCase();

const token = process.env.TELEGRAM_BOT_TOKEN || '';
const allowed = new Set(csv(process.env.TELEGRAM_TEAM_USERNAMES).map(norm));
const staticIds = csv(process.env.TELEGRAM_CHAT_IDS);
const storePath = path.resolve(
  process.env.TELEGRAM_STORE_PATH || path.join(__dirname, '..', '..', 'data', 'telegram-chats.json')
);

const enabled = Boolean(token);
const api = (method) => `https://api.telegram.org/bot${token}/${method}`;
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Never log the token: axios errors can contain the request URL.
const why = (e) => e?.response?.data?.description || e?.message || 'unknown error';

let registered = {}; // username -> chat id
function load() {
  try {
    registered = JSON.parse(fs.readFileSync(storePath, 'utf8')) || {};
  } catch {
    registered = {};
  }
}
function save() {
  try {
    fs.mkdirSync(path.dirname(storePath), { recursive: true });
    fs.writeFileSync(storePath, JSON.stringify(registered, null, 2));
  } catch (e) {
    console.warn('[telegram] could not save registered chats:', e.message);
  }
}

const chatIds = () => [...new Set([...staticIds, ...Object.values(registered).map(String)])];

async function reply(chatId, text) {
  try {
    await axios.post(api('sendMessage'), { chat_id: chatId, text }, { timeout: 15000 });
  } catch (e) {
    console.warn('[telegram] reply failed:', why(e));
  }
}

async function handle(m) {
  if (!m || m.chat?.type !== 'private' || !String(m.text || '').startsWith('/start')) return;
  const username = norm(m.from?.username);
  if (username && allowed.has(username)) {
    registered[username] = m.chat.id;
    save();
    console.log(`[telegram] registered @${username}`);
    await reply(m.chat.id, '✅ You are registered. You will get PopDEX scam alerts here.');
  } else {
    await reply(m.chat.id, 'Sorry, this bot is only for the PopDEX team.');
  }
}

let started = false;
function start() {
  if (!enabled || started) return;
  started = true;
  load();
  console.log(`[telegram] alerts on (${chatIds().length} chat${chatIds().length === 1 ? '' : 's'} ready, ${allowed.size} allowed username${allowed.size === 1 ? '' : 's'}).`);
  (async () => {
    let offset = 0;
    let lastErr = '';
    for (;;) {
      try {
        const r = await axios.get(api('getUpdates'), {
          params: { timeout: 25, offset, allowed_updates: JSON.stringify(['message']) },
          timeout: 35000,
        });
        lastErr = '';
        for (const u of r.data?.result || []) {
          offset = u.update_id + 1;
          await handle(u.message);
        }
      } catch (e) {
        const msg = why(e);
        if (msg !== lastErr) console.warn('[telegram] polling problem:', msg);
        lastErr = msg;
        await sleep(10000);
      }
    }
  })();
}

async function notify(html) {
  if (!enabled) return;
  const ids = chatIds();
  if (!ids.length) {
    console.warn('[telegram] no team member has pressed Start yet, nobody to alert.');
    return;
  }
  const results = await Promise.allSettled(
    ids.map((id) =>
      axios.post(
        api('sendMessage'),
        { chat_id: id, text: html.slice(0, 4000), parse_mode: 'HTML', disable_web_page_preview: true },
        { timeout: 15000 }
      )
    )
  );
  results.forEach((r, i) => {
    if (r.status === 'rejected') console.warn(`[telegram] could not alert chat ${ids[i]}:`, why(r.reason));
  });
}

module.exports = { enabled, start, notify, esc, _handle: handle, _chatIds: chatIds };
