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

//SECURE: secret comes from the .env and not the code
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true }
}));

//make the user that is logged able to be available to each page.
app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  next();
});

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