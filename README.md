# SAP-CA3 - Blog

this is a small project that i built with express,EJS,Node and SQLite, users have many functions such as registering, logging in, posting, commenitng and an admin can manage users.

two main branches: 
Insecure - this is the purposely made insecure verison that is vulnerable to: SQL injection, cross site scripting and sensitive data exposure
Secure - this is the version with fixes, using specific queries, output encoding, secuirty headers, CSRF tokens, session security, account lock outs and rate limiting.

# do the following before running the application
1. git clone https://github.com/Greg680/SAP-CA3.git
2. cd SAP-CA3
3. git checkout secure or insecure
4. npm install

!there is sample vaules present in the .env.example!
you can use the following to copy the .env.example into .env: copy .env.example .env

SESSION_SECRET: a random string to sign a session token
ADMIN_PASSWORD: password for admin
USER_PASSWORD: password for the generated users (atleast 12 characters)
BCRYPT_COST: work factor

# to run the application
1. npm run db:init (used to prefill the db with pre-exisitng users)
2. npm start
3. open http://localhost:3000

# to run testing (only secure branch)
1. npm test