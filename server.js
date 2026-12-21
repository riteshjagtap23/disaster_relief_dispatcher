require('dotenv').config();
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');

const app = express();

// --- CONFIGURATION ---
const PORT = process.env.PORT || 3000;
const MASTER_ADMIN_CODE = process.env.MASTER_ADMIN_CODE || "Admin123";
const DB_PATH = process.env.DATABASE_FILE || path.join(__dirname, 'disaster_relief.db');
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.createHash('sha256').update(MASTER_ADMIN_CODE).digest('hex');

// --- MIDDLEWARES ---
app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Request Logger
app.use((req, res, next) => {
    const start = Date.now();
    res.on('finish', () => {
        const duration = Date.now() - start;
        const status = res.statusCode;
        const icon = status < 300 ? '✅' : status < 400 ? '🔀' : status < 500 ? '⚠️' : '❌';
        console.log(`[${new Date().toISOString().split('T')[1].slice(0, 8)}] ${icon} ${req.method} ${req.originalUrl} -> ${status} (${duration}ms)`);
    });
    next();
});

// --- HELPER UTILITIES ---
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
    if (!storedHash) return false;
    if (!storedHash.includes(':')) {
        return password === storedHash;
    }
    const [salt, key] = storedHash.split(':');
    const keyBuffer = Buffer.from(key, 'hex');
    const matchBuffer = crypto.scryptSync(password, salt, 64);
    return crypto.timingSafeEqual(keyBuffer, matchBuffer);
}

function sanitize(str) {
    return typeof str === 'string' ? str.trim() : str;
}

function createAuthToken(user) {
    const payload = Buffer.from(JSON.stringify({
        userId: user.UserID,
        role: user.Role,
        exp: Date.now() + 24 * 60 * 60 * 1000
    })).toString('base64url');
    const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
    return `${payload}.${sig}`;
}

function verifyAuthToken(token) {
    if (!token || !token.includes('.')) return null;
    const [payload, sig] = token.split('.');
    const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
    if (sig.length !== expectedSig.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
}

function requireAdmin(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    const decoded = verifyAuthToken(token);
    if (!decoded) return res.status(401).json({ error: 'Authentication required' });
    if (decoded.role !== 'ADMIN') return res.status(403).json({ error: 'Admin access required' });
    req.user = decoded;
    next();
}

// --- DATABASE INITIALIZATION ---
const db = new sqlite3.Database(DB_PATH, (err) => {
    if (err) {
        console.error('❌ Failed to connect to SQLite database:', err.message);
        process.exit(1);
    }
    
    console.log('⚡ Connected to SQLite database! [WAL High-Concurreny Mode]');

    db.run('PRAGMA journal_mode = WAL;');
    db.run('PRAGMA synchronous = NORMAL;');
    db.run('PRAGMA foreign_keys = ON;');

    db.serialize(() => {
        db.run(`CREATE TABLE IF NOT EXISTS USER (
            UserID INTEGER PRIMARY KEY AUTOINCREMENT,
            FullName TEXT NOT NULL,
            Email TEXT UNIQUE NOT NULL COLLATE NOCASE,
            Phone TEXT NOT NULL,
            PasswordHash TEXT NOT NULL,
            Role TEXT NOT NULL CHECK(Role IN ('CITIZEN', 'VOLUNTEER', 'ADMIN')),
            OrganizationName TEXT,
            OrganizationPhone TEXT, 
            CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP
        )`);

        db.run(`CREATE TABLE IF NOT EXISTS RESOURCE_REQUEST (
            RequestID INTEGER PRIMARY KEY AUTOINCREMENT,
            RequesterID INTEGER, 
            VolunteerID INTEGER,
            CategoryID TEXT NOT NULL,
            Latitude REAL NOT NULL,
            Longitude REAL NOT NULL,
            UrgencyLevel TEXT NOT NULL, 
            Status TEXT DEFAULT 'Pending' CHECK(Status IN ('Pending', 'Claimed', 'Resolved')),
            ETA TEXT, 
            CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (RequesterID) REFERENCES USER(UserID) ON DELETE SET NULL,
            FOREIGN KEY (VolunteerID) REFERENCES USER(UserID) ON DELETE SET NULL
        )`);

        db.run(`CREATE INDEX IF NOT EXISTS idx_user_email ON USER(Email)`);
        db.run(`CREATE INDEX IF NOT EXISTS idx_user_role_org ON USER(Role, OrganizationName)`);
        db.run(`CREATE INDEX IF NOT EXISTS idx_requests_status ON RESOURCE_REQUEST(Status)`);
        db.run(`CREATE INDEX IF NOT EXISTS idx_requests_coords ON RESOURCE_REQUEST(Latitude, Longitude)`);
    });
});

// --- SYSTEM & HEALTH ROUTES ---
app.get('/api/health', (req, res) => {
    res.status(200).json({
        status: 'UP',
        timestamp: new Date().toISOString(),
        uptimeSeconds: Math.floor(process.uptime()),
        memoryUsageMB: Math.round(process.memoryUsage().heapUsed / 1024 / 1024)
    });
});

app.get('/api/stats', (req, res) => {
    const statsQuery = `
        SELECT 
            (SELECT COUNT(*) FROM RESOURCE_REQUEST) AS totalTickets,
            (SELECT COUNT(*) FROM RESOURCE_REQUEST WHERE Status = 'Pending') AS pendingTickets,
            (SELECT COUNT(*) FROM RESOURCE_REQUEST WHERE Status = 'Claimed') AS claimedTickets,
            (SELECT COUNT(*) FROM RESOURCE_REQUEST WHERE Status = 'Resolved') AS resolvedTickets,
            (SELECT COUNT(*) FROM USER WHERE Role = 'VOLUNTEER') AS totalVolunteers,
            (SELECT COUNT(*) FROM USER WHERE Role = 'CITIZEN') AS totalCitizens,
            (SELECT COUNT(DISTINCT OrganizationName) FROM USER WHERE Role = 'VOLUNTEER' AND OrganizationName IS NOT NULL) AS totalOrgs
    `;
    db.get(statsQuery, [], (err, stats) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch statistics' });
        res.status(200).json(stats);
    });
});

// --- USER MANAGEMENT ROUTES ---
// GET all users (Admin view)
app.get('/api/users', requireAdmin, (req, res) => {
    const sqlQuery = `
        SELECT UserID, FullName, Email, Phone, Role, OrganizationName, OrganizationPhone, CreatedAt 
        FROM USER 
        ORDER BY UserID DESC
    `;
    db.all(sqlQuery, [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch users' });
        res.status(200).json(rows || []);
    });
});

// GET single user profile
app.get('/api/users/:id', (req, res) => {
    const userId = parseInt(req.params.id, 10);
    if (isNaN(userId)) return res.status(400).json({ error: 'Invalid User ID' });

    db.get(`SELECT UserID, FullName, Email, Phone, Role, OrganizationName, OrganizationPhone, CreatedAt FROM USER WHERE UserID = ?`, [userId], (err, user) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch profile' });
        if (!user) return res.status(404).json({ error: 'User profile not found' });
        res.status(200).json(user);
    });
});

// DELETE / BAN specific user account
app.delete('/api/users/:id', requireAdmin, (req, res) => {
    const userId = parseInt(req.params.id, 10);
    if (isNaN(userId)) return res.status(400).json({ error: 'Invalid User ID' });

    // Unassign tickets claimed by this volunteer before deleting
    db.run(`UPDATE RESOURCE_REQUEST SET Status = 'Pending', VolunteerID = NULL, ETA = NULL WHERE VolunteerID = ?`, [userId], (errUnassign) => {
        db.run(`DELETE FROM USER WHERE UserID = ?`, [userId], function(errDelete) {
            if (errDelete) return res.status(500).json({ error: 'Failed to ban user account' });
            if (this.changes === 0) return res.status(404).json({ error: 'User account not found or already removed' });
            res.status(200).json({ message: 'User account has been banned and permanently removed! 🚫' });
        });
    });
});

// --- AUTHENTICATION ROUTES ---
app.post('/api/signup', (req, res) => {
    const fullName = sanitize(req.body.fullName);
    const email = sanitize(req.body.email)?.toLowerCase();
    const phone = sanitize(req.body.phone);
    const password = req.body.password;
    const role = sanitize(req.body.role)?.toUpperCase() || 'CITIZEN';
    const organizationName = sanitize(req.body.organizationName) || null;
    const orgPhone = sanitize(req.body.orgPhone) || null;
    const adminCode = sanitize(req.body.adminCode);

    if (!fullName || !email || !phone || !password) {
        return res.status(400).json({ error: '⚠️ All required fields must be provided!' });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ error: '⚠️ Please enter a valid email address!' });
    }

    if (password.length < 6) {
        return res.status(400).json({ error: '⚠️ Password must be at least 6 characters long!' });
    }

    if (role === 'ADMIN' && adminCode !== MASTER_ADMIN_CODE) {
        return res.status(403).json({ error: '🚨 Invalid Master Admin Code!' });
    }

    if (!['CITIZEN', 'VOLUNTEER', 'ADMIN'].includes(role)) {
        return res.status(400).json({ error: '⚠️ Invalid account role!' });
    }

    const secureHash = hashPassword(password);
    const sqlQuery = `INSERT INTO USER (FullName, Email, Phone, PasswordHash, Role, OrganizationName, OrganizationPhone) VALUES (?, ?, ?, ?, ?, ?, ?)`;
    
    db.run(sqlQuery, [fullName, email, phone, secureHash, role, organizationName, orgPhone], function(err) {
        if (err) {
            if (err.message.includes('UNIQUE constraint failed')) {
                return res.status(400).json({ error: 'Email already registered! ❌' });
            }
            return res.status(500).json({ error: 'Database error during registration.' });
        }
        res.status(201).json({ message: 'Account Created Successfully! 🎉', userId: this.lastID, fullName: fullName });
    });
});

app.post('/api/login', (req, res) => {
    const email = sanitize(req.body.email)?.toLowerCase();
    const password = req.body.password;

    if (!email || !password) {
        return res.status(400).json({ error: '⚠️ Email and password are required!' });
    }

    db.get(`SELECT * FROM USER WHERE Email = ?`, [email], (err, user) => {
        if (err) {
            return res.status(500).json({ error: 'Internal server error' });
        }
        if (!user || !verifyPassword(password, user.PasswordHash)) {
            return res.status(401).json({ error: 'Invalid Credentials ❌' });
        }

        res.status(200).json({ 
            message: 'Login Successful! ✅', 
            token: createAuthToken(user),
            role: user.Role, 
            userId: user.UserID,
            fullName: user.FullName,
            email: user.Email,
            phone: user.Phone,
            organizationName: user.OrganizationName,
            organizationPhone: user.OrganizationPhone
        });
    });
});

// --- TICKET MANAGEMENT ROUTES ---
app.post('/api/tickets', (req, res) => {
    const latitude = parseFloat(req.body.latitude);
    const longitude = parseFloat(req.body.longitude);
    const categoryId = sanitize(req.body.categoryId) || 'General Emergency';
    const urgencyLevel = sanitize(req.body.urgencyLevel) || 'High';
    const requesterId = req.body.requesterId ? parseInt(req.body.requesterId, 10) : null;

    if (isNaN(latitude) || isNaN(longitude) || latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) {
        return res.status(400).json({ error: '⚠️ Valid GPS coordinates (latitude & longitude) are required!' });
    }

    const sqlQuery = `INSERT INTO RESOURCE_REQUEST (Latitude, Longitude, CategoryID, UrgencyLevel, RequesterID) VALUES (?, ?, ?, ?, ?)`;
    db.run(sqlQuery, [latitude, longitude, categoryId, urgencyLevel, requesterId], function(err) {
        if (err) return res.status(500).json({ error: 'Failed to create emergency ticket: ' + err.message });
        res.status(201).json({ message: 'SOS Ticket Created!', ticketId: this.lastID });
    });
});

app.get('/api/tickets', (req, res) => {
    const { status, category } = req.query;
    let query = `SELECT * FROM RESOURCE_REQUEST`;
    const params = [];
    const conditions = [];

    if (status) {
        conditions.push(`Status = ?`);
        params.push(status);
    }
    if (category) {
        conditions.push(`CategoryID = ?`);
        params.push(category);
    }

    if (conditions.length > 0) {
        query += ` WHERE ` + conditions.join(' AND ');
    }
    query += ` ORDER BY RequestID DESC`;

    db.all(query, params, (err, rows) => {
        if (err) return res.status(500).json({ error: 'Failed to retrieve tickets' });
        res.status(200).json(rows || []);
    });
});

app.get('/api/tickets/:id', (req, res) => {
    const ticketId = parseInt(req.params.id, 10);
    if (isNaN(ticketId)) return res.status(400).json({ error: 'Invalid Ticket ID' });

    const sqlQuery = `
        SELECT 
            r.*, 
            u.FullName AS VolName, 
            u.Phone AS VolPhone, 
            COALESCE(u.OrganizationName, 'First Response Network') AS VolOrg, 
            COALESCE(u.OrganizationPhone, u.Phone, 'Emergency Hotline') AS VolOrgPhone
        FROM RESOURCE_REQUEST r 
        LEFT JOIN USER u ON r.VolunteerID = u.UserID 
        WHERE r.RequestID = ?
    `;
    db.get(sqlQuery, [ticketId], (err, row) => {
        if (err) return res.status(500).json({ error: 'Failed to retrieve ticket' });
        if (!row) return res.status(404).json({ error: 'Ticket not found' });
        res.status(200).json(row);
    });
});

app.patch('/api/tickets/:id/claim', (req, res) => {
    const ticketId = parseInt(req.params.id, 10);
    const eta = sanitize(req.body.eta) || 'Immediate';
    const volunteerId = req.body.volunteerId ? parseInt(req.body.volunteerId, 10) : null;

    if (isNaN(ticketId)) return res.status(400).json({ error: 'Invalid Ticket ID' });

    const verifyUserSql = `SELECT UserID, Role, OrganizationName FROM USER WHERE UserID = ?`;
    db.get(verifyUserSql, [volunteerId], (err, user) => {
        let actualVolunteerId = null;

        if (user && (user.Role === 'VOLUNTEER' || user.Role === 'ADMIN')) {
            actualVolunteerId = user.UserID;
        }

        if (!actualVolunteerId) {
            db.get(`SELECT UserID FROM USER WHERE Role = 'VOLUNTEER' AND OrganizationName IS NOT NULL ORDER BY UserID ASC LIMIT 1`, [], (errFallback, defaultVol) => {
                const finalVolId = defaultVol ? defaultVol.UserID : (user ? user.UserID : null);
                
                const updateQuery = `UPDATE RESOURCE_REQUEST SET Status = 'Claimed', ETA = ?, VolunteerID = ? WHERE RequestID = ?`;
                db.run(updateQuery, [eta, finalVolId, ticketId], function(errUpdate) {
                    if (errUpdate) return res.status(500).json({ error: 'Failed to claim ticket' });
                    res.status(200).json({ message: 'Ticket Claimed! ✋' });
                });
            });
        } else {
            const updateQuery = `UPDATE RESOURCE_REQUEST SET Status = 'Claimed', ETA = ?, VolunteerID = ? WHERE RequestID = ?`;
            db.run(updateQuery, [eta, actualVolunteerId, ticketId], function(errUpdate) {
                if (errUpdate) return res.status(500).json({ error: 'Failed to claim ticket' });
                res.status(200).json({ message: 'Ticket Claimed! ✋' });
            });
        }
    });
});

app.patch('/api/tickets/:id/resolve', (req, res) => {
    const ticketId = parseInt(req.params.id, 10);
    if (isNaN(ticketId)) return res.status(400).json({ error: 'Invalid Ticket ID' });

    db.run(`UPDATE RESOURCE_REQUEST SET Status = 'Resolved' WHERE RequestID = ?`, [ticketId], function(err) {
        if (err) return res.status(500).json({ error: 'Failed to resolve ticket' });
        if (this.changes === 0) return res.status(404).json({ error: 'Ticket not found' });
        res.status(200).json({ message: 'Ticket Resolved! ✅' });
    });
});

// --- ADMIN & ORGANIZATION ROUTES 👑 ---
app.get('/api/organizations', (req, res) => {
    const sqlQuery = `
        SELECT DISTINCT OrganizationName, OrganizationPhone 
        FROM USER 
        WHERE Role = 'VOLUNTEER' AND OrganizationName IS NOT NULL AND TRIM(OrganizationName) != ''
        ORDER BY OrganizationName ASC
    `;
    db.all(sqlQuery, [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch organizations' });
        res.status(200).json(rows || []);
    });
});

app.delete('/api/tickets/:id', (req, res) => {
    const ticketId = parseInt(req.params.id, 10);
    if (isNaN(ticketId)) return res.status(400).json({ error: 'Invalid Ticket ID' });

    db.run(`DELETE FROM RESOURCE_REQUEST WHERE RequestID = ?`, [ticketId], function(err) {
        if (err) return res.status(500).json({ error: 'Failed to discard ticket' });
        if (this.changes === 0) return res.status(404).json({ error: 'Ticket not found' });
        res.status(200).json({ message: 'Ticket Discarded Successfully! 🗑️' });
    });
});

// Ban Organization and all associated volunteer accounts
app.delete('/api/organizations/:name', (req, res) => {
    const orgName = sanitize(decodeURIComponent(req.params.name));
    if (!orgName) return res.status(400).json({ error: 'Organization name is required' });

    const unclaimSql = `
        UPDATE RESOURCE_REQUEST 
        SET Status = 'Pending', VolunteerID = NULL, ETA = NULL 
        WHERE VolunteerID IN (
            SELECT UserID FROM USER WHERE LOWER(TRIM(OrganizationName)) = LOWER(TRIM(?))
        )
    `;
    db.run(unclaimSql, [orgName], (errUnclaim) => {
        db.run(`DELETE FROM USER WHERE LOWER(TRIM(OrganizationName)) = LOWER(TRIM(?)) AND Role = 'VOLUNTEER'`, [orgName], function(err) {
            if (err) return res.status(500).json({ error: 'Failed to ban organization' });
            if (this.changes === 0) return res.status(404).json({ error: 'Organization not found! ❌' });
            res.status(200).json({ message: `Organization '${orgName}' and all associated accounts have been permanently banned! 🚫` });
        });
    });
});

// Catch-all for undefined API routes
app.use('/api', (req, res) => {
    res.status(404).json({ error: `API route ${req.method} ${req.originalUrl} not found` });
});

// --- SERVER START & GRACEFUL SHUTDOWN ---
const server = app.listen(PORT, '0.0.0.0', () => { 
    console.log(`===============================================`);
    console.log(`🌐 Disaster Relief Dispatcher API is LIVE!`);
    console.log(`🔗 Listening:   http://0.0.0.0:${PORT}`);
    console.log(`🛡️  Admin Code:  ${process.env.MASTER_ADMIN_CODE ? 'configured via env' : 'using default fallback'}`);
    console.log(`🗄️  Database:    ${DB_PATH}`);
    console.log(`===============================================`);
});

function handleShutdown(signal) {
    console.log(`\n🛑 Received ${signal}. Gracefully closing HTTP server & SQLite...`);
    server.close(() => {
        db.close((err) => {
            if (err) console.error('Error closing database:', err.message);
            else console.log('🗄️ Database connection closed.');
            process.exit(0);
        });
    });
}

process.on('SIGINT', () => handleShutdown('SIGINT'));
process.on('SIGTERM', () => handleShutdown('SIGTERM'));