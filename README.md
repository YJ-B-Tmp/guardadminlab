SIA01 Lab 2: Admin authentication
Files transcribed from Appendix A of the lab handout (Listings 2 to 16). tests/schema.sqlite.sql is not in the PDF; it was written to mirror schema.sql for SQLite.

Run the tests (no database server needed)
php tests/run.php
Expected: 16 PASS lines, then All 16 tests passed.

Run the website (needs MySQL or MariaDB)
Create the database: mysql -u root -p -e "CREATE DATABASE sia01_admin CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
If your MySQL user or password differs from root with no password, set DB_USER and DB_PASS first.
From this folder: php -S 127.0.0.1:8080
Open http://127.0.0.1:8080/
