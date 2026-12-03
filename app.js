const path = require('path');
const express = require('express');
const session = require('express-session');
const routes = require('./src/routes');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

//*insecure secrets and cookie settings
app.use(session({
  secret: 'secret',
  resave: false,
  saveUninitialized: true,
  cookie: { httpOnly: false }
}));

//make the user that is logged in available to all pages
app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  next();
});

app.get('/', (req, res) => res.render('home', { title: 'Home' }));
app.use('/', routes);

app.use((req, res) => {
  res.status(404).render('error', { title: 'Not found', message: 'Page not found.', stack: null });
});

//*insecure exposing sensitive data
app.use((err, req, res, next) => {
  res.status(500).render('error', { title: 'Error', message: err.message, stack: err.stack });
});

// start the server only when run directly
if (require.main === module) {
  app.listen(3000, () => console.log('Blog (INSECURE) running on http://localhost:3000'));
}
module.exports = app;