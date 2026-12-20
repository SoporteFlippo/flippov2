/**
 * ============================================================================
 * FLIPPO - BACKEND API & BASE DE DATOS (Node.js + Express + SQLite)
 * ============================================================================
 * 
 * CÓMO EJECUTAR EN VISUAL STUDIO CODE:
 * 1. Abre una carpeta nueva en VS Code y guarda este archivo como `server.js`.
 * 2. Abre la terminal en VS Code (Ctrl + Ñ o menú Terminal -> New Terminal).
 * 3. Ejecuta:  npm init -y
 * 4. Instala las dependencias:  npm install express cors sqlite3 bcryptjs jsonwebtoken
 * 5. Inicia el servidor:  node server.js
 * 
 * Tu API quedará corriendo en: http://localhost:3000
 * La base de datos `flippo.db` se creará automáticamente en la misma carpeta.
 */

const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'flippo_secreto_dev_cambiar_en_produccion';

// ============================================================================
// 1. MIDDLEWARES (Configuración del servidor)
// ============================================================================
app.use(cors()); // Permite que tu index.html o app móvil se conecte sin bloqueos
app.use(express.json({ limit: '15mb' })); // Permite subir imágenes en Base64 (Cara A y B)

// ============================================================================
// 2. CONEXIÓN Y CREACIÓN DE LA BASE DE DATOS (SQLite)
// ============================================================================
const dbPath = path.join(__dirname, 'flippo.db');
const db = new sqlite3.Database(dbPath, (err) => {
    if (err) {
        console.error('❌ Error al conectar con SQLite:', err.message);
    } else {
        console.log('✅ Conectado a la base de datos SQLite en:', dbPath);
        inicializarTablas();
    }
});

/**
 * Crea las tablas si no existen todavía.
 * Aquí es donde puedes AGREGAR o QUITAR columnas para nuevas funciones.
 */
function inicializarTablas() {
    db.serialize(() => {
        // Tabla de Usuarios
        db.run(`
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT,
                avatar TEXT DEFAULT '🚀',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        `);

        // Tabla de Publicaciones (Flippos)
        db.run(`
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                caption TEXT,
                category TEXT DEFAULT 'General',
                holo_filter TEXT DEFAULT 'prism',
                label_a TEXT DEFAULT 'A',
                label_b TEXT DEFAULT 'B',
                img_a TEXT NOT NULL,
                img_b TEXT NOT NULL,
                likes_count INTEGER DEFAULT 0,
                dislikes_count INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        `);

        // Tabla de Comentarios
        db.run(`
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
            )
        `);

        // Insertar un usuario de prueba por defecto si la tabla está vacía
        db.run(`
            INSERT OR IGNORE INTO users (id, username, display_name, avatar)
            VALUES (1, '@tu_perfil', 'Creador Flippo', '🚀')
        `);
    });
}

/**
 * Middleware para verificar que el usuario envió un token JWT válido.
 */
function requireAuth(req, res, next) {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;

    if (!token) {
        return res.status(401).json({ error: 'Necesitas iniciar sesión para hacer esto.' });
    }

    try {
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch {
        return res.status(401).json({ error: 'Tu sesión expiró. Inicia sesión de nuevo.' });
    }
}

// ============================================================================
// 3. RUTAS DE LA API (ENDPOINTS)
// ============================================================================

// Ruta de salud para comprobar que el servidor está encendido
app.get('/api/status', (req, res) => {
    res.json({
        app: 'Flippo API',
        status: 'online',
        database: 'SQLite',
        timestamp: new Date().toISOString()
    });
});

/**
 * POST /api/auth/register
 * Registra un nuevo usuario en la base de datos.
 */
app.post('/api/auth/register', async (req, res) => {
    const { username, email, display_name, password, avatar = '🚀' } = req.body;

    if (!username || !password) {
        return res.status(400).json({ error: 'Usuario y contraseña son obligatorios.' });
    }

    const cleanUsername = username.trim().startsWith('@') ? username.trim() : `@${username.trim()}`;
    const hash = await bcrypt.hash(password, 10);

    const sql = `
        INSERT INTO users (username, email, display_name, password_hash, avatar)
        VALUES (?, ?, ?, ?, ?)
    `;

    db.run(sql, [cleanUsername, email || null, display_name || cleanUsername, hash, avatar], function (err) {
        if (err) {
            return res.status(400).json({ error: 'Ese usuario o correo ya existe.' });
        }

        const user = {
            id: this.lastID,
            username: cleanUsername,
            display_name: display_name || cleanUsername,
            avatar
        };

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });

        res.status(201).json({
            message: 'Usuario registrado correctamente',
            user,
            token
        });
    });
});

/**
 * POST /api/auth/login
 * Inicia sesión y devuelve un token JWT.
 */
app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ error: 'Ingresa tu usuario y contraseña.' });
    }

    const cleanUsername = username.trim().startsWith('@') ? username.trim() : `@${username.trim()}`;

    db.get('SELECT * FROM users WHERE username = ?', [cleanUsername], async (err, user) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!user || !user.password_hash) {
            return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
        }

        const ok = await bcrypt.compare(password, user.password_hash);
        if (!ok) {
            return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
        }

        const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });

        res.json({
            message: 'Sesión iniciada',
            user: {
                id: user.id,
                username: user.username,
                display_name: user.display_name,
                avatar: user.avatar
            },
            token
        });
    });
});

/**
 * GET /api/posts
 * Devuelve todos los Flippos guardados junto con el usuario y comentarios.
 */
app.get('/api/posts', (req, res) => {
    const sql = `
        SELECT p.*, u.username, u.display_name, u.avatar
        FROM posts p
        LEFT JOIN users u ON p.user_id = u.id
        ORDER BY p.created_at DESC
    `;

    db.all(sql, [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

/**
 * POST /api/posts
 * Crea un nuevo Flippo en la base de datos (requiere sesión iniciada).
 */
app.post('/api/posts', requireAuth, (req, res) => {
    const user_id = req.user.id;
    const {
        caption = '',
        category = 'General',
        holo_filter = 'prism',
        label_a = 'A',
        label_b = 'B',
        img_a,
        img_b
    } = req.body;

    if (!img_a || !img_b) {
        return res.status(400).json({ error: 'Se requieren las 2 imágenes (img_a e img_b).' });
    }

    const sql = `
        INSERT INTO posts (user_id, caption, category, holo_filter, label_a, label_b, img_a, img_b)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `;

    db.run(sql, [user_id, caption, category, holo_filter, label_a, label_b, img_a, img_b], function (err) {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.status(201).json({
            message: 'Flippo guardado en la base de datos',
            id: this.lastID
        });
    });
});

/**
 * POST /api/posts/:id/react
 * Registra una reacción:
 * - { type: 'glue' }  -> Pegar tarjeta (Like +1)
 * - { type: 'rip' }   -> Romper tarjeta (Dislike +1)
 */
app.post('/api/posts/:id/react', (req, res) => {
    const postId = req.params.id;
    const { type } = req.body;

    let column = '';
    if (type === 'glue') column = 'likes_count';
    else if (type === 'rip') column = 'dislikes_count';
    else return res.status(400).json({ error: "Tipo inválido. Usa 'glue' o 'rip'." });

    db.run(`UPDATE posts SET ${column} = ${column} + 1 WHERE id = ?`, [postId], function (err) {
        if (err) return res.status(500).json({ error: err.message });
        if (this.changes === 0) return res.status(404).json({ error: 'Flippo no encontrado.' });
        res.json({ message: `Reacción '${type}' registrada`, postId });
    });
});

/**
 * POST /api/posts/:id/comments
 * Agrega un comentario a un Flippo específico.
 */
app.post('/api/posts/:id/comments', (req, res) => {
    const postId = req.params.id;
    const { username = '@tu_perfil', content } = req.body;

    if (!content || !content.trim()) {
        return res.status(400).json({ error: 'El comentario no puede estar vacío.' });
    }

    const sql = 'INSERT INTO comments (post_id, username, content) VALUES (?, ?, ?)';
    db.run(sql, [postId, username, content.trim()], function (err) {
        if (err) return res.status(500).json({ error: err.message });
        res.status(201).json({
            id: this.lastID,
            post_id: Number(postId),
            username,
            content: content.trim()
        });
    });
});

/**
 * DELETE /api/posts/:id
 * Elimina un Flippo (y sus comentarios por ON DELETE CASCADE).
 */
app.delete('/api/posts/:id', (req, res) => {
    db.run('DELETE FROM posts WHERE id = ?', [req.params.id], function (err) {
        if (err) return res.status(500).json({ error: err.message });
        if (this.changes === 0) return res.status(404).json({ error: 'Flippo no encontrado.' });
        res.json({ message: 'Flippo eliminado correctamente' });
    });
});

// ============================================================================
// 4. INICIAR SERVIDOR
// ============================================================================
app.listen(PORT, () => {
    console.log(`🚀 Servidor Flippo corriendo en http://localhost:${PORT}`);
    console.log(`📌 Endpoints disponibles:`);
    console.log(`   GET    http://localhost:${PORT}/api/status`);
    console.log(`   POST   http://localhost:${PORT}/api/auth/register`);
    console.log(`   POST   http://localhost:${PORT}/api/auth/login`);
    console.log(`   GET    http://localhost:${PORT}/api/posts`);
    console.log(`   POST   http://localhost:${PORT}/api/posts`);
    console.log(`   POST   http://localhost:${PORT}/api/posts/:id/react`);
    console.log(`   POST   http://localhost:${PORT}/api/posts/:id/comments`);
    console.log(`   DELETE http://localhost:${PORT}/api/posts/:id`);
});