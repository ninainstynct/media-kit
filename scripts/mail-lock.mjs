// Verschlüsselt die Mail-Vorlagen (AES-256-GCM, Schlüssel per PBKDF2 aus dem Passwort).
// Die lesbaren Originale und das Passwort liegen NICHT in diesem öffentlichen Repo.
// Aufruf: node scripts/mail-lock.mjs <Ordner mit Originalen> <Passwort-Datei>
import { readFileSync, writeFileSync, readdirSync, existsSync, mkdirSync } from 'node:fs';
import { pbkdf2Sync, createCipheriv, randomBytes } from 'node:crypto';

const [src, pwFile] = process.argv.slice(2);
if (!src || !pwFile) { console.error('Aufruf: node scripts/mail-lock.mjs <Originale> <Passwort-Datei>'); process.exit(1); }
const pw = readFileSync(pwFile, 'utf8').trim();
if (pw.length < 12) { console.error('Passwort zu kurz (mindestens 12 Zeichen)'); process.exit(1); }
const ITER = 600000, salt = randomBytes(16), key = pbkdf2Sync(pw, salt, ITER, 32, 'sha256');
const shell = readFileSync(new URL('./mail-lock.html', import.meta.url), 'utf8');
const pages = ['.', ...readdirSync(src, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name)].filter(d => existsSync(`${src}/${d}/index.html`));
for (const p of pages) {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([c.update(readFileSync(`${src}/${p}/index.html`)), c.final(), c.getAuthTag()]);
  mkdirSync(`mail/${p}`, { recursive: true });
  writeFileSync(`mail/${p}/index.html`, shell.replace('__DATA__', JSON.stringify({ salt: salt.toString('base64'), iv: iv.toString('base64'), iter: ITER, data: data.toString('base64') })));
}
console.log('Verschlüsselt:', pages.length, 'Seiten');
