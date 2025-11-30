require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const authRoutes = require('./routes/auth');
const accessControlRoutes = require('./routes/accessControl');
const { auditMiddleware } = require('./middleware/auditLogger');
const mfaRoutes = require('./routes/mfa');


const app = express();

// Middleware
app.use(express.json()); 
app.use(auditMiddleware);
// Routes
app.use('/api/auth', authRoutes);
app.use('/api/access', accessControlRoutes);




// Add after other routes
app.use('/api/mfa', mfaRoutes);

// Basic test route
app.get('/', (req, res) => {
  res.send('CSS Project 2 Server is Running!');
});


// Database connection and server start
const PORT = process.env.PORT || 8080;
app.listen(PORT,()=>{
    console.log(`Server is running on port ${PORT}.`);
});


const { MongoClient, ServerApiVersion } = require('mongodb');
const uri = "mongodb://mahletassefacodes:Kv8Dg6CO3NI7PNBE@ac-w1htauw-shard-00-00.d5stbgk.mongodb.net:27017,ac-w1htauw-shard-00-01.d5stbgk.mongodb.net:27017,ac-w1htauw-shard-00-02.d5stbgk.mongodb.net:27017/?ssl=true&replicaSet=atlas-rfnnki-shard-0&authSource=admin&retryWrites=true&w=majority&appName=ClusterJob";

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

async function run() {
  try {
    await client.connect();
    console.log("Pinged your deployment. You successfully connected to MongoDB!");
  } finally {
    await client.close();
  }
}
run().catch(console.dir);
mongoose
    .connect(uri)
    .then(()=>{
        console.log("Successfully connect to MongoDB.");
    })
    .catch(err=>{
        console.error("Connection error",err);
        process.exit();
    });
