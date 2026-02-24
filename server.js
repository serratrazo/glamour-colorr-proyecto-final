const express = require('express');
const cors = require('cors');
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { port, db, jwtSecret, bcryptSalt } = require('./config');

const app = express();
app.use(cors());
app.use(express.json());

// ------------------- Conexión a MySQL -------------------
const connection = mysql.createConnection(db);
connection.connect(err => {
  if (err) {
    console.error('Error de conexión a MySQL:', err);
    return;
  }
  console.log('Conectado a MySQL ✅');
});

// ------------------- Middleware de autenticación -------------------
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.sendStatus(401);

  jwt.verify(token, jwtSecret, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
}

// 🚀 Ruta básica de prueba
app.get('/', (req, res) => {
  res.send('Servidor funcionando 🚀 con MySQL (usuarios) y productos en DB');
});

// ------------------- Autenticación y Usuarios (MySQL) -------------------

// Registro de usuario
app.post('/register', async (req, res, next) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ message: 'Usuario y contraseña son obligatorios' });
    }

    const hashedPassword = await bcrypt.hash(password, bcryptSalt);
    connection.query(
      'INSERT INTO users (username, password) VALUES (?, ?)',
      [username, hashedPassword],
      (err, results) => {
        if (err) return next(err);
        res.status(201).json({ message: 'Usuario registrado', id: results.insertId });
      }
    );
  } catch (error) {
    next(error);
  }
});

// Login de usuario
app.post('/login', (req, res, next) => {
  const { username, password } = req.body;
  connection.query('SELECT * FROM users WHERE username = ?', [username], async (err, results) => {
    if (err) return next(err);
    if (results.length === 0) return res.status(401).json({ message: 'Usuario no encontrado' });

    const user = results[0];
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ message: 'Credenciales inválidas' });

    const token = jwt.sign({ id: user.id, username: user.username }, jwtSecret, { expiresIn: '1h' });
    res.json({ token });
  });
});

// ------------------- CRUD de Productos (MySQL) -------------------

// GET /productos → devuelve todos los productos (protegido)
app.get('/productos', authenticateToken, (req, res, next) => {
  connection.query('SELECT * FROM productos', (err, results) => {
    if (err) return next(err);
    res.json(results);
  });
});

// POST /productos → crear nuevo producto (protegido) ||| TODO: ARREGLAR TEST
app.post('/productos', authenticateToken, (req, res, next) => {
  const { nombre, marca, precio, stock } = req.body;
  if (!nombre || !marca || precio == null || stock == null) {
    return res.status(400).json({ message: 'Campos requeridos: nombre, marca, precio, stock' });
  }

  connection.query(
    'INSERT INTO productos (nombre, marca, precio, stock) VALUES (?, ?, ?, ?)',
    [nombre, marca, precio, stock],
    (err, result) => {
      if (err) return next(err);
      connection.query('SELECT * FROM productos WHERE id = ?', [result.insertId], (err2, rows) => {
        if (err2) return next(err2);
        res.status(201).json({ message: 'Producto agregado', data: rows[0] });
      });
    }
  );
});

// PUT /productos/:id → actualizar producto (protegido)
app.put('/productos/:id', authenticateToken, (req, res, next) => {
  const { id } = req.params;
  const { nombre, marca, precio, stock } = req.body;

  // Construir SET dinámico según campos provistos
  const fields = [];
  const values = [];
  if (nombre !== undefined) { fields.push('nombre = ?'); values.push(nombre); }
  if (marca !== undefined) { fields.push('marca = ?'); values.push(marca); }
  if (precio !== undefined) { fields.push('precio = ?'); values.push(precio); }
  if (stock !== undefined) { fields.push('stock = ?'); values.push(stock); }

  if (fields.length === 0) return res.status(400).json({ message: 'No hay campos para actualizar' });

  const sql = `UPDATE productos SET ${fields.join(', ')} WHERE id = ?`;
  values.push(id);

  connection.query(sql, values, (err, result) => {
    if (err) return next(err);
    if (result.affectedRows === 0) return res.status(404).json({ message: 'Producto no encontrado' });
    connection.query('SELECT * FROM productos WHERE id = ?', [id], (err2, rows) => {
      if (err2) return next(err2);
      res.json({ message: 'Producto actualizado', data: rows[0] });
    });
  });
});

// DELETE /productos/:id → eliminar producto (protegido)
app.delete('/productos/:id', authenticateToken, (req, res, next) => {
  const { id } = req.params;
  connection.query('DELETE FROM productos WHERE id = ?', [id], (err, result) => {
    if (err) return next(err);
    if (result.affectedRows === 0) return res.status(404).json({ message: 'Producto no encontrado' });
    res.json({ message: 'Producto eliminado exitosamente' });
  });
});

// ------------------- Middleware de errores -------------------
function errorHandler(err, req, res, next) {
  console.error('Error detectado:', err.stack);
  res.status(500).json({
    message: 'Ocurrió un error en el servidor',
    error: err.message
  });
}
app.use(errorHandler);

// Exponer la conexión en app.locals para facilitar pruebas
app.locals.connection = connection;

// ------------------- Servidor -------------------
if (require.main === module) {
  app.listen(port, () => {
    console.log(`Servidor corriendo en http://localhost:${port}`);
  });
}

module.exports = app;