//runs with: npm run db:init (stop the app first)
const fs = require('fs');
const path = require('path');
const Database = require('../src/database');

const db = Database.getInstance();
db.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));

// INSECURE: passwords are stored exactly as typed (plain text)
const addUser = db.prepare('INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)');
const addPost = db.prepare('INSERT INTO posts (user_id, title, body) VALUES (?, ?, ?)');
const addComment = db.prepare('INSERT INTO comments (post_id, user_id, body) VALUES (?, ?, ?)');

addUser.run('admin', 'admin123', 'admin@blog.local', 'admin');
const brian = addUser.run('brian', 'pass', 'brian@blog.local', 'user').lastInsertRowid;
const greg = addUser.run('greg', 'pass', 'greg@blog.local', 'user').lastInsertRowid;

const post = addPost.run(brian, 'Welcome to my Blog', 'This is the first post.').lastInsertRowid;
addPost.run(greg, 'Notes on web security', 'Always check before you click phishig links');
addComment.run(post, greg, 'Great to be here!');
console.log('Database created');