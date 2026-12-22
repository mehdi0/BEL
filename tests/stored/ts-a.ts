app.post("/c", async (req, res) => { await prisma.comment.create({ data: { text: req.body.text, state: "new" } }); res.json({}); });
app.get("/c", async (req, res) => {
  const cs = await prisma.comment.findMany();
  let h = "";
  for (const c of cs) { h += "<p>" + c.text + "</p>"; }
  res.send(h);
});
app.get("/json", async (req, res) => { const cs = await prisma.comment.findMany(); res.send(cs); });
