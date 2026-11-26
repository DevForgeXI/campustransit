require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { createClient } = require('@supabase/supabase-js');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);
const upload = multer({ storage: multer.memoryStorage() });

const auth = (roles = []) => (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (roles.length && !roles.includes(decoded.role)) return res.status(403).json({ error: 'Forbidden' });
        req.user = decoded;
        next();
    } catch { res.status(401).json({ error: 'Invalid token' }); }
};

// 1. REGISTER (New Student Account)
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;
        if (!name || !email || !password) return res.status(400).json({ error: 'All fields are required' });
        const hash = await bcrypt.hash(password, 10);
        const { rows } = await pool.query(
            "INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, 'STUDENT') RETURNING id, name, role",
            [name, email, hash]
        );
        const token = jwt.sign({ id: rows[0].id, role: rows[0].role, name: rows[0].name }, process.env.JWT_SECRET);
        res.json({ token, role: rows[0].role, name: rows[0].name });
    } catch (err) {
        if (err.code === '23505') return res.status(400).json({ error: 'Email already registered' });
        res.status(500).json({ error: err.message });
    }
});

// 2. LOGIN
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const { rows } = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (!rows[0] || !(await bcrypt.compare(password, rows[0].password_hash))) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        const token = jwt.sign({ id: rows[0].id, role: rows[0].role, name: rows[0].name }, process.env.JWT_SECRET);
        res.json({ token, role: rows[0].role, name: rows[0].name });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 3. GET ROUTES & STOPS
app.get('/api/routes', auth(), async (req, res) => {
    try {
        const routes = await pool.query('SELECT * FROM view_route_occupancy ORDER BY route_id');
        const stops = await pool.query('SELECT * FROM route_stops ORDER BY stop_sequence');
        res.json({ routes: routes.rows, stops: stops.rows });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 4. APPLY FOR PASS
app.post('/api/passes/apply', auth(['STUDENT']), upload.single('idProof'), async (req, res) => {
    const { route_id, stop_id } = req.body;
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const routeRes = await client.query('SELECT * FROM bus_routes WHERE id = $1 FOR UPDATE', [route_id]);
        const countRes = await client.query("SELECT COUNT(*) FROM bus_passes WHERE route_id = $1 AND status = 'ACTIVE'", [route_id]);
        
        if (parseInt(countRes.rows[0].count) >= routeRes.rows[0].max_seat_capacity) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: 'Bus route is at full capacity' });
        }

        let blobUrl = 'https://lzaqaaozeqcahymcjnzu.supabase.co/storage/v1/object/public/student-proofs/default-id.png';
        if (req.file) {
            const fileName = `${Date.now()}-${req.file.originalname.replace(/\s+/g, '_')}`;
            const { error: uploadErr } = await supabase.storage.from('student-proofs').upload(fileName, req.file.buffer, { contentType: req.file.mimetype });
            if (!uploadErr) {
                const { data } = supabase.storage.from('student-proofs').getPublicUrl(fileName);
                blobUrl = data.publicUrl;
            }
        }

        await client.query(
            "INSERT INTO bus_passes (user_id, route_id, stop_id, proof_blob_url, valid_until) VALUES ($1, $2, $3, $4, '2026-12-31')",
            [req.user.id, route_id, stop_id, blobUrl]
        );
        await client.query('COMMIT');
        res.json({ message: 'Pass requested successfully!' });
    } catch (err) {
        await client.query('ROLLBACK');
        res.status(500).json({ error: err.message });
    } finally { client.release(); }
});

// 5. GET PASSES
app.get('/api/passes', auth(), async (req, res) => {
    try {
        const query = req.user.role === 'ADMIN'
            ? `SELECT p.*, u.name AS student_name, r.route_number, s.stop_name FROM bus_passes p 
               JOIN users u ON p.user_id = u.id JOIN bus_routes r ON p.route_id = r.id JOIN route_stops s ON p.stop_id = s.id ORDER BY p.id DESC`
            : `SELECT p.*, r.route_number, s.stop_name FROM bus_passes p 
               JOIN bus_routes r ON p.route_id = r.id JOIN route_stops s ON p.stop_id = s.id WHERE p.user_id = $1 ORDER BY p.id DESC`;
        const { rows } = await pool.query(query, req.user.role === 'ADMIN' ? [] : [req.user.id]);
        res.json(rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 6. APPROVE / REVOKE PASS
app.patch('/api/passes/:id/status', auth(['ADMIN']), async (req, res) => {
    try {
        const { status } = req.body;
        const token = status === 'ACTIVE' ? `PASS-${crypto.randomBytes(3).toString('hex').toUpperCase()}` : null;
        await pool.query('UPDATE bus_passes SET status = $1, pass_token = COALESCE($2, pass_token) WHERE id = $3', [status, token, req.params.id]);
        res.json({ message: `Pass updated to ${status}` });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 7. VERIFY BOARDING
app.post('/api/passes/verify', auth(['ADMIN']), async (req, res) => {
    try {
        const { pass_token } = req.body;
        const { rows } = await pool.query("SELECT * FROM bus_passes WHERE pass_token = $1 AND status = 'ACTIVE'", [pass_token]);
        if (!rows[0]) return res.status(404).json({ error: 'Invalid or Inactive Pass!' });
        await pool.query('INSERT INTO boarding_logs (pass_id, verified_by) VALUES ($1, $2)', [rows[0].id, req.user.id]);
        res.json({ message: 'Boarding Verified & Logged!' });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 8. GET BOARDING LOGS (Admin Audit Trail)
app.get('/api/boarding-logs', auth(['ADMIN']), async (req, res) => {
    try {
        const { rows } = await pool.query(`
            SELECT b.id, b.boarding_timestamp, p.pass_token, u.name AS student_name, r.route_number
            FROM boarding_logs b
            JOIN bus_passes p ON b.pass_id = p.id
            JOIN users u ON p.user_id = u.id
            JOIN bus_routes r ON p.route_id = r.id
            ORDER BY b.boarding_timestamp DESC LIMIT 10
        `);
        res.json(rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.listen(process.env.PORT || 3000, () => console.log('CampusTransit running on http://localhost:3000'));
