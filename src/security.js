//security events to records an event, and every listener reacts to it
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const EventEmitter = require('events');

const LOG_DIR = path.join(__dirname, '..', 'logs');
const LOG_FILE = path.join(LOG_DIR, 'security.log');

//removes new lines so an attacker cant fake extra log entries for log injection.
function clean(value) {
  return String(value).replace(/[\r\n]+/g, ' ').slice(0, 200);
}

class SecurityEvents extends EventEmitter {
  record(type, severity, req, details = {}) {
    const safeDetails = {};
    for (const key of Object.keys(details)) safeDetails[key] = clean(details[key]);

    this.emit('event', {
      time: new Date().toISOString(),
      type,
      severity,
      user: req.session && req.session.user ? req.session.user.username : null,
      ip: req.ip,
      details: safeDetails
    });
  }
}

const events = new SecurityEvents();

//first listener writes every event as one JSON line to logs/security.log
events.on('event', event => {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  fs.appendFileSync(LOG_FILE, JSON.stringify(event) + '\n');
});

//second listener alert monitor, 5 failed logins from one IP within 5 minutes raises a HIGH alert
const failedLogins = new Map();
events.on('event', event => {
  if (event.type !== 'login_failure') return;
  const now = Date.now();
  const recent = (failedLogins.get(event.ip) || []).filter(time => now - time < 5 * 60 * 1000);
  recent.push(now);
  failedLogins.set(event.ip, recent);

  if (recent.length === 5) {
    const alert = { time: new Date().toISOString(), type: 'alert_brute_force', severity: 'HIGH', user: null, ip: event.ip, details: { failedLogins: '5 in 5 minutes' } };
    console.warn('SECURITY ALERT:', JSON.stringify(alert));
    events.emit('event', alert);
  }
});

//SYNCHRONIZER TOKEN: every form sends back a secret token stored in the session
function csrfProtection(req, res, next) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  res.locals.csrfToken = req.session.csrfToken;

  if (req.method === 'POST') {
    const sent = Buffer.from(String((req.body && req.body._csrf) || ''));
    const expected = Buffer.from(req.session.csrfToken);
    //timingSafeEqual is used to compare in constant time, so the token cant be guessed from what the response time is.
    if (sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
      events.record('csrf_failure', 'MEDIUM', req, { path: req.path });
      return res.status(403).render('error', { title: 'Forbidden', message: 'Invalid or missing form token. Please go back and try again.' });
    }
  }
  next();
}
module.exports = { events, csrfProtection };