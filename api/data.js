const crypto = require('crypto');
const ID = '1RoVFNFXG9FqzfmExlBiS4mTrttMBc7wUfhH7IfYTds8';
const b64 = v => Buffer.from(JSON.stringify(v)).toString('base64url');
const hash = v => crypto.createHash('sha256').update(String(v)).digest();

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  const { DASH_PASSWORD, GOOGLE_SA_KEY } = process.env;
  if (!DASH_PASSWORD || !GOOGLE_SA_KEY)
    return res.status(503).json({ error: 'সেটআপ বাকি: Vercel-এ DASH_PASSWORD ও GOOGLE_SA_KEY বসিয়ে Redeploy করুন।' });
  if (!crypto.timingSafeEqual(hash(req.body?.password), hash(DASH_PASSWORD))) {
    await new Promise(r => setTimeout(r, 1500));
    return res.status(401).json({ error: 'পাসওয়ার্ড ভুল।' });
  }
  try {
    const key = JSON.parse(GOOGLE_SA_KEY);
    const now = Math.floor(Date.now() / 1000);
    const unsigned = b64({ alg: 'RS256', typ: 'JWT' }) + '.' + b64({
      iss: key.client_email, scope: 'https://www.googleapis.com/auth/spreadsheets.readonly',
      aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
    const jwt = unsigned + '.' + crypto.sign('RSA-SHA256', Buffer.from(unsigned), key.private_key).toString('base64url');
    const t = await (await fetch('https://oauth2.googleapis.com/token', { method: 'POST',
      body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt }) })).json();
    if (!t.access_token) throw new Error('token');
    const fields = 'sheets(properties.title,data.rowData.values(formattedValue,effectiveValue))';
    const r = await fetch(`https://sheets.googleapis.com/v4/spreadsheets/${ID}?includeGridData=true&fields=${encodeURIComponent(fields)}`,
      { headers: { Authorization: 'Bearer ' + t.access_token } });
    if (!r.ok) throw new Error('sheet ' + r.status);
    res.status(200).json(await r.json());
  } catch (e) {
    console.error(e.message);
    res.status(502).json({ error: 'শিট পড়া যায়নি। Sheets API চালু আছে কি না এবং শিটটি service account-এর সাথে শেয়ার করা কি না দেখুন।' });
  }
};
