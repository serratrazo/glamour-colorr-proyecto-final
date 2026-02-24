const request = require('supertest');
const jwt = require('jsonwebtoken');
const app = require('../server');
const { jwtSecret } = require('../config');

describe('Rutas HTTP básicas y protegidas', () => {
  test('GET / debe responder 200 con mensaje', async () => {
    const res = await request(app).get('/');
    expect(res.statusCode).toBe(200);
    expect(res.text).toMatch(/Servidor funcionando/);
  });

  test('POST /register sin datos debe devolver 400', async () => {
    const res = await request(app).post('/register').send({});
    expect(res.statusCode).toBe(400);
    expect(res.body).toHaveProperty('message');
  });

  test('GET /productos sin token debe devolver 401', async () => {
    const res = await request(app).get('/productos');
    expect(res.statusCode).toBe(401);
  });

  test('POST /productos con token válido y DB mockeada debe comportarse correctamente', async () => {
    // Mockear connection.query en app.locals
    app.locals.connection = {
      query: jest.fn((sql, params, cb) => {
        if (typeof params === 'function') { cb = params; }
        if (sql.startsWith('INSERT INTO productos')) {
          return cb(null, { insertId: 123 });
        }
        if (sql.startsWith('SELECT * FROM productos WHERE id = ?')) {
          return cb(null, [{ id: 123, nombre: 'X', marca: 'Y', precio: 10, stock: 5 }]);
        }
        return cb(null, []);
      })
    };

    const token = jwt.sign({ id: 1, username: 'u' }, jwtSecret, { expiresIn: '1h' });

    const res = await request(app)
      .post('/productos')
      .set('Authorization', `Bearer ${token}`)
      .send({ nombre: 'X', marca: 'Y', precio: 10, stock: 5 });

    expect([201,200]).toContain(res.statusCode);
    expect(res.body).toHaveProperty('message');
  });
});
