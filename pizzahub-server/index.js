require("dotenv").config();
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");

const app = express();
const port = process.env.PORT || 5000;

app.use(
  cors({
    origin: [process.env.CLIENT_URL, "http://localhost:3000"],
    credentials: true,
  })
);

const client = new MongoClient(process.env.MONGODB_URI, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

async function run() {
  const db = client.db("pizzahub");
  const usersCollection = db.collection("user"); // Better Auth default user collection
  const menuItemsCollection = db.collection("menuItems");
  const ordersCollection = db.collection("orders");
  const transactionsCollection = db.collection("transactions");

  // ==========================================
  // 1. STRIPE WEBHOOK (MUST BE BEFORE express.json())
  // ==========================================
  app.post("/webhook/stripe", express.raw({ type: "application/json" }), async (req, res) => {
    const sig = req.headers["stripe-signature"];
    let event;

    try {
      event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
    } catch (err) {
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    if (event.type === "checkout.session.completed") {
      const session = event.data.object;
      const vendorId = session.metadata?.vendorId;

      if (vendorId) {
        const expiresAt = new Date();
        expiresAt.setDate(expiresAt.getDate() + 30);

        // Activate Premium ONLY after verified webhook
        await usersCollection.updateOne(
          { _id: new ObjectId(vendorId) },
          {
            $set: {
              subscriptionPlan: "premium",
              subscriptionExpiresAt: expiresAt.toISOString(),
            },
          }
        );

        await transactionsCollection.insertOne({
          vendorId,
          plan: "premium",
          amount: session.amount_total / 100,
          currency: session.currency,
          stripeSessionId: session.id,
          stripeSubscriptionId: session.subscription || session.payment_intent,
          status: "paid",
          createdAt: new Date().toISOString(),
        });
      }
    }

    res.json({ received: true });
  });

  // JSON Parser for all other routes
  app.use(express.json());

  // ==========================================
  // 2. AUTH & ROLE MIDDLEWARES
  // ==========================================
  const verifyJWT = async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Unauthorized: Missing token" });
    }

    const token = authHeader.split(" ")[1];
    jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
      if (err) return res.status(403).json({ message: "Forbidden: Invalid or expired token" });

      const user = await usersCollection.findOne({ email: decoded.email });
      if (!user) return res.status(401).json({ message: "Unauthorized: User not found" });
      if (user.isBlocked) {
        return res.status(403).json({ message: "Your account has been blocked by Admin." });
      }

      req.user = user; // Always trust DB user, never client payload
      next();
    });
  };

  const requireRole = (...allowedRoles) => (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: "Forbidden: Insufficient permissions" });
    }
    next();
  };

  // Issue JWT Token
  app.post("/api/jwt", async (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: "Email is required" });

    const user = await usersCollection.findOne({ email });
    if (!user) return res.status(404).json({ message: "User not found" });

    const token = jwt.sign({ email: user.email, role: user.role }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });
    res.json({ token, user });
  });

  // ==========================================
  // 3. PUBLIC & CHALLENGE MENU ROUTES
  // ==========================================
  // GET /api/menu-items (Search, Category, Location, Price Sort, Featured)
  app.get("/api/menu-items", async (req, res) => {
    try {
      const { search, category, location, sort, limit } = req.query;
      const query = { status: "approved" };

      if (search) {
        query.$or = [
          { itemName: { $regex: search, $options: "i" } },
          { description: { $regex: search, $options: "i" } },
        ];
      }
      if (category && category !== "All") query.category = category;
      if (location) query.location = { $regex: location, $options: "i" };

      let sortOption = { createdAt: -1 };
      if (sort === "price_asc") sortOption = { price: 1 };
      if (sort === "price_desc") sortOption = { price: -1 };

      let cursor = menuItemsCollection.find(query).sort(sortOption);
      if (limit) cursor = cursor.limit(parseInt(limit, 10));

      const items = await cursor.toArray();
      res.json(items);
    } catch (err) {
      res.status(500).json({ message: "Failed to fetch menu items" });
    }
  });

  // GET /api/menu-items/:id (Protected: Logged-in users)
  app.get("/api/menu-items/:id", verifyJWT, async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid menu item ID" });
      }
      const item = await menuItemsCollection.findOne({ _id: new ObjectId(req.params.id) });
      if (!item) return res.status(404).json({ message: "Menu item not found" });
      res.json(item);
    } catch (err) {
      res.status(500).json({ message: "Error loading item details" });
    }
  });

  // ==========================================
  // 4. VENDOR ROUTES
  // ==========================================
  // GET /api/vendor/menu-items
  app.get("/api/vendor/menu-items", verifyJWT, requireRole("vendor"), async (req, res) => {
    const items = await menuItemsCollection
      .find({ vendorId: req.user._id.toString() })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(items);
  });

  // POST /api/vendor/menu-items (Enforces Free Plan 3-item limit)
  app.post("/api/vendor/menu-items", verifyJWT, requireRole("vendor"), async (req, res) => {
    try {
      const { itemName, category, description, price, location, images } = req.body;
      const vendorId = req.user._id.toString();

      // Check Free Plan limit (max 3 active/pending items)
      if (req.user.subscriptionPlan !== "premium") {
        const activeCount = await menuItemsCollection.countDocuments({
          vendorId,
          status: { $in: ["approved", "pending"] },
        });
        if (activeCount >= 3) {
          return res.status(403).json({
            message: "Free plan limit reached (max 3 items). Upgrade to Premium for unlimited items.",
          });
        }
      }

      const newItem = {
        vendorId,
        vendorName: req.user.businessName || req.user.name,
        vendorEmail: req.user.email,
        isPremiumVendor: req.user.subscriptionPlan === "premium",
        itemName,
        category,
        description,
        price: parseFloat(price),
        location,
        images: Array.isArray(images) ? images : [images],
        status: "pending", // Default until Admin approves
        createdAt: new Date().toISOString(),
      };

      const result = await menuItemsCollection.insertOne(newItem);
      res.status(201).json({ ...newItem, _id: result.insertedId });
    } catch (err) {
      res.status(500).json({ message: "Failed to add menu item" });
    }
  });

  // PATCH /api/vendor/menu-items/:id
  app.patch("/api/vendor/menu-items/:id", verifyJWT, requireRole("vendor"), async (req, res) => {
    const item = await menuItemsCollection.findOne({ _id: new ObjectId(req.params.id) });
    if (!item) return res.status(404).json({ message: "Item not found" });
    if (item.vendorId !== req.user._id.toString()) {
      return res.status(403).json({ message: "Forbidden: Not your menu item" });
    }

    const { itemName, category, description, price, location, status } = req.body;
    const updateFields = { itemName, category, description, price: parseFloat(price), location };
    if (status === "inactive" || status === "approved") {
      updateFields.status = status;
    }

    await menuItemsCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: updateFields });
    res.json({ message: "Menu item updated" });
  });

  // DELETE /api/vendor/menu-items/:id
  app.delete("/api/vendor/menu-items/:id", verifyJWT, requireRole("vendor"), async (req, res) => {
    const item = await menuItemsCollection.findOne({ _id: new ObjectId(req.params.id) });
    if (!item) return res.status(404).json({ message: "Item not found" });
    if (item.vendorId !== req.user._id.toString()) {
      return res.status(403).json({ message: "Forbidden: Not your menu item" });
    }

    await menuItemsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
    res.json({ message: "Menu item deleted" });
  });

  // Stripe Checkout Session for Vendor Premium Upgrade
  app.post("/api/vendor/create-checkout-session", verifyJWT, requireRole("vendor"), async (req, res) => {
    try {
      const session = await stripe.checkout.sessions.create({
        payment_method_types: ["card"],
        mode: "payment",
        customer_email: req.user.email,
        line_items: [
          {
            price_data: {
              currency: "usd",
              product_data: {
                name: "PizzaHub Vendor Premium Plan (30 Days)",
                description: "Unlimited menu items, Premium badge, and Featured homepage placement.",
              },
              unit_amount: parseInt(process.env.STRIPE_PREMIUM_PRICE_AMOUNT || "1999", 10),
            },
            quantity: 1,
          },
        ],
        metadata: {
          vendorId: req.user._id.toString(),
        },
        success_url: `${process.env.CLIENT_URL}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.CLIENT_URL}/payment/cancel`,
      });

      res.json({ url: session.url });
    } catch (err) {
      res.status(500).json({ message: "Stripe checkout failed", error: err.message });
    }
  });

  // ==========================================
  // 5. ORDER MANAGEMENT ROUTES
  // ==========================================
  // POST /api/orders (Customer only — no Stripe needed per instructions)
  app.post("/api/orders", verifyJWT, requireRole("customer"), async (req, res) => {
    try {
      const { itemId, deliveryDate, deliveryAddress, message } = req.body;
      const item = await menuItemsCollection.findOne({ _id: new ObjectId(itemId) });

      if (!item || item.status !== "approved") {
        return res.status(400).json({ message: "This item is not available for ordering." });
      }
      if (item.vendorId === req.user._id.toString()) {
        return res.status(403).json({ message: "Vendors cannot order their own items." });
      }

      // Prevent duplicate active orders for same item + deliveryDate
      const duplicate = await ordersCollection.findOne({
        customerId: req.user._id.toString(),
        itemId,
        deliveryDate,
        status: { $in: ["pending", "accepted"] },
      });
      if (duplicate) {
        return res.status(400).json({
          message: "You already have an active order for this pizza on the selected date.",
        });
      }

      const order = {
        itemId,
        itemName: item.itemName,
        itemImage: item.images?.[0] || "",
        price: item.price,
        vendorId: item.vendorId,
        vendorName: item.vendorName,
        customerId: req.user._id.toString(),
        customerName: req.user.name,
        customerEmail: req.user.email,
        deliveryDate,
        deliveryAddress,
        message: message || "",
        status: "pending",
        createdAt: new Date().toISOString(),
      };

      const result = await ordersCollection.insertOne(order);
      res.status(201).json({ ...order, _id: result.insertedId });
    } catch (err) {
      res.status(500).json({ message: "Failed to place order" });
    }
  });

  // GET /api/orders/customer
  app.get("/api/orders/customer", verifyJWT, requireRole("customer"), async (req, res) => {
    const orders = await ordersCollection
      .find({ customerId: req.user._id.toString() })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  });

  // PATCH /api/orders/:id/cancel (Customer cancels own pending order)
  app.patch("/api/orders/:id/cancel", verifyJWT, requireRole("customer"), async (req, res) => {
    const order = await ordersCollection.findOne({ _id: new ObjectId(req.params.id) });
    if (!order) return res.status(404).json({ message: "Order not found" });
    if (order.customerId !== req.user._id.toString()) {
      return res.status(403).json({ message: "Forbidden: Not your order" });
    }
    if (order.status !== "pending") {
      return res.status(400).json({ message: "Only pending orders can be cancelled." });
    }

    await ordersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { status: "cancelled" } });
    res.json({ message: "Order cancelled successfully" });
  });

  // GET /api/orders/vendor
  app.get("/api/orders/vendor", verifyJWT, requireRole("vendor"), async (req, res) => {
    const orders = await ordersCollection
      .find({ vendorId: req.user._id.toString() })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  });

  // PATCH /api/orders/:id/status (Vendor accepts/rejects own pending order once)
  app.patch("/api/orders/:id/status", verifyJWT, requireRole("vendor"), async (req, res) => {
    const { status } = req.body;
    if (!["accepted", "rejected"].includes(status)) {
      return res.status(400).json({ message: "Invalid status" });
    }

    const order = await ordersCollection.findOne({ _id: new ObjectId(req.params.id) });
    if (!order) return res.status(404).json({ message: "Order not found" });
    if (order.vendorId !== req.user._id.toString()) {
      return res.status(403).json({ message: "Forbidden: Not your restaurant's order" });
    }
    if (order.status !== "pending") {
      return res.status(400).json({ message: "Order has already been processed." });
    }

    await ordersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { status } });
    res.json({ message: `Order ${status}` });
  });

  // ==========================================
  // 6. PROFILE UPDATE (Prevent role/plan tampering)
  // ==========================================
  app.patch("/api/profile", verifyJWT, async (req, res) => {
    const { name, image, businessName } = req.body;
    const updateDoc = { name };
    if (image) updateDoc.image = image;
    if (req.user.role === "vendor" && businessName) updateDoc.businessName = businessName;

    await usersCollection.updateOne({ _id: req.user._id }, { $set: updateDoc });
    res.json({ message: "Profile updated successfully" });
  });

  // ==========================================
  // 7. ADMIN ROUTES
  // ==========================================
  app.get("/api/admin/stats", verifyJWT, requireRole("admin"), async (req, res) => {
    const [totalUsers, totalVendors, totalCustomers, totalMenuItems, pendingMenuItems, totalTransactions] =
      await Promise.all([
        usersCollection.countDocuments(),
        usersCollection.countDocuments({ role: "vendor" }),
        usersCollection.countDocuments({ role: "customer" }),
        menuItemsCollection.countDocuments(),
        menuItemsCollection.countDocuments({ status: "pending" }),
        transactionsCollection.countDocuments(),
      ]);

    res.json({ totalUsers, totalVendors, totalCustomers, totalMenuItems, pendingMenuItems, totalTransactions });
  });

  app.get("/api/admin/users", verifyJWT, requireRole("admin"), async (req, res) => {
    const { search, role } = req.query;
    const query = {};
    if (role && role !== "all") query.role = role;
    if (search) {
      query.$or = [
        { name: { $regex: search, $options: "i" } },
        { email: { $regex: search, $options: "i" } },
      ];
    }
    const users = await usersCollection.find(query).toArray();
    res.json(users);
  });

  app.patch("/api/admin/users/:id/block", verifyJWT, requireRole("admin"), async (req, res) => {
    const { isBlocked } = req.body;
    await usersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { isBlocked: Boolean(isBlocked) } });
    res.json({ message: isBlocked ? "User blocked" : "User unblocked" });
  });

  app.get("/api/admin/menu-items", verifyJWT, requireRole("admin"), async (req, res) => {
    const items = await menuItemsCollection.find().sort({ createdAt: -1 }).toArray();
    res.json(items);
  });

  app.patch("/api/admin/menu-items/:id/status", verifyJWT, requireRole("admin"), async (req, res) => {
    const { status } = req.body; // approved, rejected, inactive
    await menuItemsCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { status } });
    res.json({ message: `Item marked as ${status}` });
  });

  app.delete("/api/admin/menu-items/:id", verifyJWT, requireRole("admin"), async (req, res) => {
    await menuItemsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
    res.json({ message: "Menu item removed by Admin" });
  });

  // Read-only Transactions for Admin (No edit endpoint exists by design)
  app.get("/api/admin/transactions", verifyJWT, requireRole("admin"), async (req, res) => {
    const transactions = await transactionsCollection.find().sort({ createdAt: -1 }).toArray();
    res.json(transactions);
  });

  console.log("PizzaHub MongoDB Connected!");
}

run().catch(console.dir);

app.get("/", (req, res) => res.send("PizzaHub API Server Running"));
app.listen(port, () => console.log(`PizzaHub Server on port ${port}`));