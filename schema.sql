-- HelpHub – Neighbourhood Help Exchange
-- PostgreSQL Database Schema

CREATE TABLE IF NOT EXISTS Users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(180) UNIQUE NOT NULL,
    aadhaar_number VARCHAR(12) UNIQUE,
    aadhaar_verified BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash TEXT NOT NULL,
    avatar_style VARCHAR(40) NOT NULL DEFAULT 'cyan',
    location VARCHAR(160) NOT NULL DEFAULT '',
    bio VARCHAR(280) NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS Volunteers (
    id SERIAL PRIMARY KEY,
    user_id INTEGER UNIQUE NOT NULL REFERENCES Users(id) ON DELETE CASCADE,
    availability VARCHAR(80) NOT NULL DEFAULT 'Available',
    service_area VARCHAR(160) NOT NULL DEFAULT '',
    skills TEXT NOT NULL DEFAULT '',
    completed_count INTEGER NOT NULL DEFAULT 0,
    joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS HelpRequests (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES Users(id) ON DELETE CASCADE,
    volunteer_id INTEGER REFERENCES Volunteers(id) ON DELETE SET NULL,
    title VARCHAR(160) NOT NULL,
    category VARCHAR(60) NOT NULL CHECK (
        category IN ('Grocery', 'Medicine', 'Elderly Help', 'Carry Items', 'Emergency')
    ),
    description TEXT NOT NULL,
    location VARCHAR(160) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'Pending' CHECK (
        status IN ('Pending', 'Accepted', 'Completed', 'Cancelled')
    ),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ContactMessages (
    id SERIAL PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(180) NOT NULL,
    message TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS OTPVerifications (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES Users(id) ON DELETE CASCADE,
    purpose VARCHAR(30) NOT NULL DEFAULT 'login',
    target VARCHAR(180) NOT NULL,
    otp_code VARCHAR(6) NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_aadhaar_number ON Users(aadhaar_number);
CREATE INDEX IF NOT EXISTS idx_helprequests_user_id ON HelpRequests(user_id);
CREATE INDEX IF NOT EXISTS idx_helprequests_status ON HelpRequests(status);
CREATE INDEX IF NOT EXISTS idx_helprequests_category ON HelpRequests(category);
CREATE INDEX IF NOT EXISTS idx_helprequests_location ON HelpRequests(location);
