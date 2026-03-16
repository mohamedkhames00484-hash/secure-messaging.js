/*
SECURE MESSAGING APPLICATION
Encryption: RSA (node-forge)
Password Security: bcrypt

Run:
npm install express bcrypt node-forge body-parser
node secure-messaging.js

Open:
http://localhost:3000
*/

const express = require("express");
const bcrypt = require("bcrypt");
const forge = require("node-forge");
const bodyParser = require("body-parser");

const app = express();
app.use(bodyParser.json());

let users = [];
let messages = [];

/* RSA KEY GENERATION */

function generateRSA(){
const keypair = forge.pki.rsa.generateKeyPair({bits:1024});
return{
publicKey:forge.pki.publicKeyToPem(keypair.publicKey),
privateKey:forge.pki.privateKeyToPem(keypair.privateKey)
};
}

/* REGISTER */

app.post("/register",async(req,res)=>{

const {username,password}=req.body;

const hash=await bcrypt.hash(password,10);

const keys=generateRSA();

const user={
id:users.length+1,
username,
password_hash:hash,
public_key:keys.publicKey,
private_key:keys.privateKey
};

users.push(user);

res.json({message:"registered",id:user.id});

});

/* LOGIN */

app.post("/login",async(req,res)=>{

const {username,password}=req.body;

const user=users.find(u=>u.username===username);

if(!user) return res.json({error:"user not found"});

const valid=await bcrypt.compare(password,user.password_hash);

if(!valid) return res.json({error:"wrong password"});

res.json({message:"login success",userId:user.id});

});

/* SEND MESSAGE */

app.post("/send",(req,res)=>{

const {sender,receiver,text}=req.body;

const receiverUser=users.find(u=>u.id==receiver);

if(!receiverUser)
return res.json({error:"receiver not found"});

const publicKey=forge.pki.publicKeyFromPem(receiverUser.public_key);

const encrypted=forge.util.encode64(
publicKey.encrypt(text)
);

messages.push({
sender,
receiver,
ciphertext:encrypted,
time:new Date()
});

res.json({message:"message sent"});

});

/* READ MESSAGES */

app.get("/messages/:id",(req,res)=>{

const id=parseInt(req.params.id);

const user=users.find(u=>u.id===id);

const privateKey=forge.pki.privateKeyFromPem(user.private_key);

const result=messages
.filter(m=>m.receiver===id)
.map(m=>{

const decrypted=privateKey.decrypt(
forge.util.decode64(m.ciphertext)
);

return{
from:m.sender,
message:decrypted,
time:m.time
};

});

res.json(result);

});

/* FRONTEND */

app.get("/",(req,res)=>{

res.send(`

<h1>Secure Messaging App (RSA)</h1>

<h3>Register</h3>
<input id="ru" placeholder="username">
<input id="rp" placeholder="password">
<button onclick="register()">Register</button>

<h3>Login</h3>
<input id="lu" placeholder="username">
<input id="lp" placeholder="password">
<button onclick="login()">Login</button>

<h3>Send Message</h3>
<input id="sender" placeholder="sender id">
<input id="receiver" placeholder="receiver id">
<input id="text" placeholder="message">
<button onclick="send()">Send</button>

<h3>Read Messages</h3>
<input id="uid" placeholder="user id">
<button onclick="read()">Load</button>

<pre id="out"></pre>

<script>

async function register(){

await fetch("/register",{
method:"POST",
headers:{"Content-Type":"application/json"},
body:JSON.stringify({
username:ru.value,
password:rp.value
})
})

alert("user created")

}

async function login(){

let r=await fetch("/login",{
method:"POST",
headers:{"Content-Type":"application/json"},
body:JSON.stringify({
username:lu.value,
password:lp.value
})
})

let d=await r.json()

alert(JSON.stringify(d))

}

async function send(){

await fetch("/send",{
method:"POST",
headers:{"Content-Type":"application/json"},
body:JSON.stringify({
sender:Number(sender.value),
receiver:Number(receiver.value),
text:text.value
})
})

alert("sent")

}

async function read(){

let r=await fetch("/messages/"+uid.value)

let d=await r.json()

out.textContent=JSON.stringify(d,null,2)

}

</script>

`);

});

app.listen(3000,()=>{
console.log("Server running on http://localhost:3000");
});
