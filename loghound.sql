CREATE DATABASE IF NOT EXISTS loghound;

USE loghound;

CREATE TABLE IF NOT EXISTS login_attempts(
  id INT NOT NULL AUTO_INCREMENT,
  ip varchar(100) NOT NULL,
  event_time DATETIME NOT NULL,
  port INT NOT NULL,
  user_name varchar(100) NOT NULL,
  event_type varchar(100) NOT NULL,
  PRIMARY KEY(id)
);