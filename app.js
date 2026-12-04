require('dotenv').config({ quiet: true });
const path = require('path');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');

//secure: fails securely, the app wont start without a secret from the .env file
if (!process.env.SESSION_SECRET) {
  console.error('SESSION_SECRET is missing. Copy .env.example to .env and set it.');
  process.exit(1);
}

const routes = require('./src/routes');
const { csrfProtection } = require('./src/security');
const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

//secure: security headers. CSP only allows scripts from this site, so injected inline scripts dont run
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
  frameguard: { action: 'deny' },
  referrerPolicy: { policy: 'no-referrer' }
}));

app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

//SECURE: secret comes from the .env and not the code / secure session cookie / HTTPS in production
app.use(session({
  name: 'sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 15 * 60 * 1000
  }
}));

//secure: absolute timeout, a login session ends after 2 hours even if it is still being used
app.use((req, res, next) => {
  if (req.session.user && Date.now() - req.session.loginTime > 2 * 60 * 60 * 1000) {
    return req.session.destroy(() => {
      res.clearCookie('sid');
      res.redirect('/login');
    });
  }
  next();
});

//make the user that is logged able to be available to each page.
app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  next();
});

//secure: every POST form must send the CSRF token
app.use(csrfProtection);

app.get('/', (req, res) => res.render('home', { title: 'Home' }));
app.use('/', routes);

app.use((req, res) => {
  res.status(404).render('error', { title: 'Not found', message: 'Page not found.' });
});

// secure: details are logged on the server only, the user gets a generic message
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).render('error', { title: 'Error', message: 'Something went wrong. Please try again later.' });
});

// Start the server only when run directly
if (require.main === module) {
  app.listen(3000, () => console.log('Blog (SECURE) running on http://localhost:3000'));
}
module.exports = app;