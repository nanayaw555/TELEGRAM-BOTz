require("dotenv").config();
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const Database = require("better-sqlite3");

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const DATA = path.join(ROOT, "data");
const UPLOADS = path.join(ROOT, "uploads");
const BOOKS = path.join(UPLOADS, "books");
const IMAGES = path.join(UPLOADS, "images");
[DATA, BOOKS, IMAGES].forEach(p => fs.mkdirSync(p, {recursive:true}));

const db = new Database(path.join(DATA, "library.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS books (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT NOT NULL,
 price REAL NOT NULL DEFAULT 0, filename TEXT NOT NULL, cover TEXT,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT, book_id INTEGER NOT NULL, buyer_name TEXT NOT NULL,
 phone TEXT NOT NULL, token TEXT, status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(book_id) REFERENCES books(id)
);`);

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.urlencoded({extended:false}));
app.use(express.json());
app.use(session({
 secret: process.env.SESSION_SECRET || "development-only-change-me",
 resave:false, saveUninitialized:false,
 cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:1000*60*60*4}
}));
app.use(express.static(path.join(ROOT,"public")));
app.use("/uploads/images", express.static(IMAGES));
const upload = multer({
 storage:multer.diskStorage({
  destination:(req,file,cb)=>cb(null,file.fieldname==="cover"?IMAGES:BOOKS),
  filename:(req,file,cb)=>cb(null,crypto.randomBytes(12).toString("hex")+path.extname(file.originalname).toLowerCase())
 }),
 limits:{fileSize:25*1024*1024},
 fileFilter:(req,file,cb)=>{
  const ext=path.extname(file.originalname).toLowerCase();
  if(file.fieldname==="book" && ext!==".pdf") return cb(new Error("Only PDF notebooks are allowed."));
  if(file.fieldname==="cover" && ![".jpg",".jpeg",".png",".webp"].includes(ext)) return cb(new Error("Cover must be JPG, PNG or WEBP."));
  cb(null,true);
 }
});
const adminOnly=(req,res,next)=>req.session.admin?next():res.status(401).json({error:"Admin login required."});
const loginLimiter=rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false});

app.get("/api/config",(req,res)=>res.json({currency:process.env.CURRENCY||"GHS",whatsapp:process.env.WHATSAPP_NUMBER||""}));
app.get("/api/books",(req,res)=>{
 const books=db.prepare("SELECT id,title,description,price,cover,created_at FROM books ORDER BY id DESC").all();
 res.json(books);
});
app.post("/api/admin/login",loginLimiter,(req,res)=>{
 const pin=String(req.body.pin||"");
 if(!process.env.ADMIN_PIN || pin!==process.env.ADMIN_PIN) return res.status(403).json({error:"Incorrect PIN."});
 req.session.admin=true; res.json({ok:true});
});
app.post("/api/admin/logout",adminOnly,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/admin/session",(req,res)=>res.json({loggedIn:!!req.session.admin}));
app.post("/api/admin/books",adminOnly,upload.fields([{name:"book",maxCount:1},{name:"cover",maxCount:1}]),(req,res)=>{
 const {title,description,price}=req.body;
 if(!title?.trim() || !description?.trim() || !req.files?.book?.[0]) return res.status(400).json({error:"Title, description and a PDF notebook are required."});
 const amount=Number(price||0);
 if(!Number.isFinite(amount)||amount<0) return res.status(400).json({error:"Enter a valid price."});
 const cover=req.files.cover?.[0]?.filename||null;
 const info=db.prepare("INSERT INTO books(title,description,price,filename,cover) VALUES(?,?,?,?,?)")
  .run(title.trim(),description.trim(),amount,req.files.book[0].filename,cover);
 res.json({ok:true,id:info.lastInsertRowid});
});
app.delete("/api/admin/books/:id",adminOnly,(req,res)=>{
 const book=db.prepare("SELECT * FROM books WHERE id=?").get(req.params.id);
 if(!book) return res.status(404).json({error:"Book not found."});
 db.prepare("DELETE FROM books WHERE id=?").run(book.id);
 [path.join(BOOKS,book.filename),book.cover&&path.join(IMAGES,book.cover)].filter(Boolean).forEach(p=>{if(fs.existsSync(p))fs.unlinkSync(p)});
 res.json({ok:true});
});
app.get("/api/admin/requests",adminOnly,(req,res)=>{
 res.json(db.prepare(`SELECT requests.*,books.title AS book_title,books.price FROM requests JOIN books ON books.id=requests.book_id ORDER BY requests.id DESC`).all());
});
app.post("/api/requests",rateLimit({windowMs:60*60*1000,limit:10}), (req,res)=>{
 const book=db.prepare("SELECT * FROM books WHERE id=?").get(req.body.bookId);
 if(!book) return res.status(404).json({error:"Book not found."});
 if(book.price<=0) return res.status(400).json({error:"This notebook is free. Download it directly."});
 const name=String(req.body.name||"").trim(), phone=String(req.body.phone||"").replace(/[^\d+]/g,"");
 if(name.length<2 || phone.replace(/\D/g,"").length<9) return res.status(400).json({error:"Enter your name and a valid WhatsApp number."});
 const info=db.prepare("INSERT INTO requests(book_id,buyer_name,phone) VALUES(?,?,?)").run(book.id,name,phone);
 res.json({ok:true,requestId:info.lastInsertRowid,message:"Request sent. The admin will review your payment."});
});
app.post("/api/admin/requests/:id/approve",adminOnly,(req,res)=>{
 const item=db.prepare("SELECT requests.*,books.filename,books.title FROM requests JOIN books ON books.id=requests.book_id WHERE requests.id=?").get(req.params.id);
 if(!item) return res.status(404).json({error:"Request not found."});
 const token=crypto.randomBytes(24).toString("hex");
 db.prepare("UPDATE requests SET status='approved',token=? WHERE id=?").run(token,item.id);
 const link=`${req.protocol}://${req.get("host")}/download/${token}`;
 const digits=item.phone.replace(/\D/g,"");
 res.json({ok:true,whatsappUrl:`https://wa.me/${digits}?text=${encodeURIComponent("Your payment has been approved for "+item.title+". Download your notebook here: "+link)}`,downloadUrl:link});
});
app.post("/api/admin/requests/:id/reject",adminOnly,(req,res)=>{
 const info=db.prepare("UPDATE requests SET status='rejected',token=NULL WHERE id=? AND status='pending'").run(req.params.id);
 if(!info.changes) return res.status(404).json({error:"Pending request not found."});
 res.json({ok:true});
});
app.get("/download/:token",(req,res)=>{
 const item=db.prepare("SELECT requests.status,books.filename,books.title FROM requests JOIN books ON books.id=requests.book_id WHERE requests.token=?").get(req.params.token);
 if(!item || item.status!=="approved") return res.status(404).send("This download link is invalid or unavailable.");
 res.download(path.join(BOOKS,item.filename),item.title+".pdf");
});
app.get("/download/free/:id",(req,res)=>{
 const book=db.prepare("SELECT * FROM books WHERE id=? AND price=0").get(req.params.id);
 if(!book) return res.status(404).send("Free notebook not found.");
 res.download(path.join(BOOKS,book.filename),book.title+".pdf");
});
app.use((err,req,res,next)=>{console.error(err.message);res.status(400).json({error:err.message||"Upload failed."});});
app.listen(PORT,()=>console.log(`ICEMAN Book Hub running on port ${PORT}`));
