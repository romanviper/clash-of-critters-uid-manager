const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, 'uids.db');
const PUBLIC_DIR = path.join(__dirname, 'public');

const db = new DatabaseSync(DB_PATH);

db.exec(`
  CREATE TABLE IF NOT EXISTS uids (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    copy_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    claimed_at TEXT
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    user_agent TEXT,
    cookie TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
  )
`);

try {
  db.exec('ALTER TABLE uids ADD COLUMN copy_count INTEGER NOT NULL DEFAULT 0');
} catch {
  // Column already exists
}

function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1e6) {
        req.destroy();
        reject(new Error('Payload too large'));
      }
    });
    req.on('end', () => resolve(body));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;

  try {
    if (pathname === '/' && req.method === 'GET') {
      const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
      const userAgent = req.headers['user-agent'] || '';
      const cookie = req.headers['cookie'] || '';
      db.prepare('INSERT INTO access_logs (ip, user_agent, cookie) VALUES (?, ?, ?)').run(
        String(ip),
        String(userAgent),
        String(cookie)
      );

      const headers = { 'Content-Type': 'text/html; charset=utf-8' };
      if (!cookie.includes('visitor_id=')) {
        const visitorId = `v_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
        headers['Set-Cookie'] = `visitor_id=${visitorId}; Path=/; Max-Age=2592000; SameSite=Lax`;
      }

      const html = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
      res.writeHead(200, headers);
      res.end(html);
      return;
    }

    if (pathname === '/api/access-logs' && req.method === 'GET') {
      const logs = db
        .prepare('SELECT id, ip, user_agent, cookie, created_at FROM access_logs ORDER BY id DESC LIMIT 50')
        .all();
      sendJson(res, 200, { logs });
      return;
    }

    if (pathname === '/api/uids' && req.method === 'GET') {
      const active = db
        .prepare("SELECT id, uid, status, copy_count, created_at FROM uids WHERE status = 'active' ORDER BY copy_count ASC, id ASC")
        .all();
      const claimed = db
        .prepare("SELECT id, uid, status, copy_count, created_at, claimed_at FROM uids WHERE status = 'claimed' ORDER BY claimed_at DESC, id DESC")
        .all();
      sendJson(res, 200, { active, claimed });
      return;
    }

    if (pathname === '/api/uids' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const { rawText } = JSON.parse(rawBody || '{}');
      if (typeof rawText !== 'string' || !rawText.trim()) {
        sendJson(res, 400, { error: 'Vui lòng nhập danh sách UID.' });
        return;
      }

      // Extract tokens separated by whitespace, commas, semicolons, or newlines
      const tokens = rawText
        .split(/[\s,;|\n\r\t]+/)
        .map((t) => t.trim())
        .filter((t) => t.length > 0);

      const uniqueTokens = [...new Set(tokens)];
      const insertStmt = db.prepare("INSERT OR IGNORE INTO uids (uid, status) VALUES (?, 'active')");

      let added = 0;
      for (const uid of uniqueTokens) {
        const result = insertStmt.run(uid);
        if (result.changes > 0) {
          added++;
        }
      }

      const skipped = tokens.length - added;
      sendJson(res, 200, {
        totalParsed: tokens.length,
        uniqueInInput: uniqueTokens.length,
        added,
        skipped,
      });
      return;
    }

    if (pathname === '/api/uids/reset-copy' && req.method === 'POST') {
      db.prepare('UPDATE uids SET copy_count = 0').run();
      sendJson(res, 200, { ok: true });
      return;
    }

    const copyMatch = pathname.match(/^\/api\/uids\/([^/]+)\/copy$/);
    if (copyMatch && req.method === 'POST') {
      const uid = decodeURIComponent(copyMatch[1]);
      const result = db
        .prepare('UPDATE uids SET copy_count = copy_count + 1 WHERE uid = ?')
        .run(uid);
      if (result.changes === 0) {
        sendJson(res, 404, { error: 'Không tìm thấy UID.' });
        return;
      }
      const row = db.prepare('SELECT copy_count FROM uids WHERE uid = ?').get(uid);
      sendJson(res, 200, { ok: true, uid, copy_count: row ? row.copy_count : 0 });
      return;
    }

    const resetCopyMatch = pathname.match(/^\/api\/uids\/([^/]+)\/reset-copy$/);
    if (resetCopyMatch && req.method === 'POST') {
      const uid = decodeURIComponent(resetCopyMatch[1]);
      const result = db.prepare('UPDATE uids SET copy_count = 0 WHERE uid = ?').run(uid);
      if (result.changes === 0) {
        sendJson(res, 404, { error: 'Không tìm thấy UID.' });
        return;
      }
      sendJson(res, 200, { ok: true, uid });
      return;
    }

    const claimMatch = pathname.match(/^\/api\/uids\/([^/]+)\/claim$/);
    if (claimMatch && req.method === 'POST') {
      const uid = decodeURIComponent(claimMatch[1]);
      const result = db
        .prepare("UPDATE uids SET status = 'claimed', claimed_at = datetime('now', 'localtime') WHERE uid = ? AND status = 'active'")
        .run(uid);
      if (result.changes === 0) {
        sendJson(res, 404, { error: 'Không tìm thấy UID trong danh sách chờ.' });
        return;
      }
      sendJson(res, 200, { ok: true, uid });
      return;
    }

    const unclaimMatch = pathname.match(/^\/api\/uids\/([^/]+)\/unclaim$/);
    if (unclaimMatch && req.method === 'POST') {
      const uid = decodeURIComponent(unclaimMatch[1]);
      const result = db
        .prepare("UPDATE uids SET status = 'active', claimed_at = NULL WHERE uid = ? AND status = 'claimed'")
        .run(uid);
      if (result.changes === 0) {
        sendJson(res, 404, { error: 'Không tìm thấy UID trong danh sách đã claim.' });
        return;
      }
      sendJson(res, 200, { ok: true, uid });
      return;
    }

    const deleteMatch = pathname.match(/^\/api\/uids\/([^/]+)$/);
    if (deleteMatch && req.method === 'DELETE') {
      const uid = decodeURIComponent(deleteMatch[1]);
      db.prepare('DELETE FROM uids WHERE uid = ?').run(uid);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (pathname === '/api/uids' && req.method === 'DELETE') {
      const status = url.searchParams.get('status');
      if (status === 'active' || status === 'claimed') {
        db.prepare('DELETE FROM uids WHERE status = ?').run(status);
      } else {
        db.prepare('DELETE FROM uids').run();
      }
      sendJson(res, 200, { ok: true });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    console.error(err);
    sendJson(res, 500, { error: 'Lỗi máy chủ nội bộ.' });
  }
});

server.listen(PORT, () => {
  console.log(`Clash of Critters UID Manager running at http://localhost:${PORT}`);
});
