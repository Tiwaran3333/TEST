// app.js
const express = require('express');
const bodyParser = require('body-parser');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(bodyParser.json());

// ==================== MySQL ====================
const db = mysql.createConnection({
  host: '49.229.108.173',
  port: 3308,
  user: 'it68b',
  password: 'it68b@2025',
  database: 'db_food_68319010019'
});

// ==================== JWT Middleware ====================
const authMiddleware = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ message: 'No token provided' });

  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'No token provided' });

  jwt.verify(token, 'secretkey', (err, decoded) => {
    if (err) return res.status(401).json({ message: 'Invalid token' });
    req.user = { id: decoded.id };
    next();
  });
};

// ==================== REGISTER ====================
app.post('/auth/register', async (req, res) => {
  const { username, firstname, lastname, password, address, phone, email } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);

  const sql = `
    INSERT INTO tbl_customers 
      (username, firstname, lastname, password, address, phone, email)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `;
  db.query(sql, [username, firstname, lastname, hashedPassword, address, phone, email], (err, result) => {
    if (err) return res.status(500).json(err);
    res.json({ message: 'User registered successfully' });
  });
});

// ==================== LOGIN ====================
app.post('/auth/login', (req, res) => {
  const { username, password } = req.body;
  db.query('SELECT * FROM tbl_customers WHERE username = ?', [username], async (err, results) => {
    if (err) return res.status(500).json(err);
    if (results.length === 0) return res.status(400).json({ message: 'User not found' });

    const user = results[0];
    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid) return res.status(400).json({ message: 'Invalid password' });

    const token = jwt.sign({ id: user.customer_id }, 'secretkey', { expiresIn: '1h' });
    res.json({ token });
  });
});

// ==================== GET ALL CUSTOMERS (Admin) ====================
app.get('/customers', authMiddleware, (req, res) => {
  const sql = 'SELECT customer_id, username, firstname, lastname, address, phone, email FROM tbl_customers';
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json(err);
    res.json(results);
  });
});

// ==================== GET MY PROFILE ====================
app.get('/customers/me', authMiddleware, (req, res) => {
  const customer_id = req.user.id;
  const sql = 'SELECT customer_id, username, firstname, lastname, address, phone, email FROM tbl_customers WHERE customer_id = ?';
  db.query(sql, [customer_id], (err, results) => {
    if (err) return res.status(500).json(err);
    res.json(results[0] || null);
  });
});

// ==================== GET CUSTOMER BY ID (Admin) ====================
app.get('/customers/:id', authMiddleware, (req, res) => {
  const customer_id = req.params.id;
  const sql = 'SELECT customer_id, username, firstname, lastname, address, phone, email FROM tbl_customers WHERE customer_id = ?';
  db.query(sql, [customer_id], (err, results) => {
    if (err) return res.status(500).json(err);
    if (results.length === 0) return res.status(404).json({ message: 'Customer not found' });
    res.json(results[0]);
  });
});

// ==================== GET MENUS ====================
app.get('/menus', (req, res) => {
  const sql = `
    SELECT m.id, m.name AS menu_name, m.price, r.name AS restaurant_name
    FROM tbl_menus m
    JOIN tbl_restaurants r ON m.restaurant_id = r.id
  `;
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json(err);
    res.json(results);
  });
});

// ==================== PLACE ORDER ====================
app.post('/orders', authMiddleware, (req, res) => {
    const customer_id = req.user.id; // จาก token
    const { restaurant_id, menu_id, quantity } = req.body;

    // ดึงราคาเมนู
    db.query('SELECT price FROM tbl_menus WHERE menu_id = ?', [menu_id], (err, results) => {
        if (err) return res.status(500).json(err);
        if (results.length === 0) return res.status(400).json({ message: 'Menu not found' });

        const price = results[0].price;
        const price_total = price * quantity;

        // บันทึกคำสั่งซื้อ
        const sqlInsert = `
            INSERT INTO tbl_orders (customer_id, restaurant_id, menu_id, quantity, price_total, status)
            VALUES (?, ?, ?, ?, ?, ?)
        `;
        db.query(sqlInsert, [customer_id, restaurant_id, menu_id, quantity, price_total, 'Processing'], (err, result) => {
            if (err) return res.status(500).json(err);
            res.json({ message: 'Order placed', price_total });
        });
    });
});


// ==================== GET ORDERS SUMMARY ====================
app.get('/orders/summary', authMiddleware, (req, res) => {
    const customer_id = req.user.id; // จาก token

    const sql = `
        SELECT CONCAT(c.firstname, ' ', c.lastname) AS customer_name,
               SUM(m.price * o.quantity) AS total_amount
        FROM tbl_orders o
        JOIN tbl_customers c ON o.customer_id = c.customer_id
        JOIN tbl_menus m ON o.menu_id = m.menu_id
        WHERE o.customer_id = ?
        GROUP BY o.customer_id
    `;

    db.query(sql, [customer_id], (err, results) => {
        if (err) return res.status(500).json(err);
        res.json(results[0] || { customer_name: '', total_amount: 0 });
    });
});



// ==================== RUN SERVER ====================
app.listen(3000, () => console.log('Server running on port 3000'));
