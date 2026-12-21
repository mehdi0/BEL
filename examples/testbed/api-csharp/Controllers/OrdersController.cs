// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Data.SqlClient;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;

namespace Acme.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class OrdersController : ControllerBase
    {
        private readonly SqlConnection _conn;
        private readonly HttpClient _http = new HttpClient();
        private readonly IOrderRepository _repo;

        // C1 SQL injection
        [HttpGet("search")]
        public IActionResult Search([FromQuery] string customer)
        {
            var cmd = new SqlCommand("SELECT * FROM Orders WHERE Customer = '" + customer + "'", _conn);
            return Ok(cmd.ExecuteReader());
        }

        // CS1 safe: parameterised
        [HttpGet("search2")]
        public IActionResult SearchSafe([FromQuery] string customer)
        {
            var cmd = new SqlCommand("SELECT * FROM Orders WHERE Customer = @c", _conn);
            cmd.Parameters.AddWithValue("@c", customer);
            return Ok(cmd.ExecuteReader());
        }

        // C2 command injection
        [HttpGet("convert")]
        public IActionResult Convert([FromQuery] string file)
        {
            Process.Start("/bin/sh", "-c \"convert " + file + " out.png\"");
            return Ok();
        }

        // C3 path traversal
        [HttpGet("invoice")]
        public IActionResult Invoice([FromQuery] string name)
        {
            return Ok(System.IO.File.ReadAllText("/srv/invoices/" + name));
        }

        // CS2 safe: only the file name
        [HttpGet("invoice2")]
        public IActionResult InvoiceSafe([FromQuery] string name)
        {
            var clean = Path.GetFileName(name);
            return Ok(System.IO.File.ReadAllText("/srv/invoices/" + clean));
        }

        // C4 SSRF
        [HttpGet("proxy")]
        public async System.Threading.Tasks.Task<IActionResult> Proxy([FromQuery] string url)
        {
            var body = await _http.GetStringAsync(url);
            return Ok(body);
        }

        // C5 open redirect
        [HttpGet("back")]
        public IActionResult Back([FromQuery] string returnUrl)
        {
            return Redirect(returnUrl);
        }

        // CS3 safe: local redirects only
        [HttpGet("back2")]
        public IActionResult BackSafe([FromQuery] string returnUrl)
        {
            return LocalRedirect(returnUrl);
        }

        // C6 insecure deserialization
        [HttpPost("restore")]
        public IActionResult Restore()
        {
            var f = new BinaryFormatter();
            return Ok(f.Deserialize(Request.Body));
        }

        // C7 division by zero
        [HttpGet("split")]
        public IActionResult Split([FromQuery] int amount, [FromQuery] int parts)
        {
            return Ok(amount / parts);
        }

        // C8 missing authorization (delete is admin-only below)
        [HttpDelete("{id}")]
        public IActionResult Delete(int id)
        {
            _repo.DeleteOrder(id);
            return Ok();
        }

        // CS4 protected twin
        [Authorize(Roles = "Admin")]
        [HttpDelete("admin/{id}")]
        public IActionResult DeleteAdmin(int id)
        {
            _repo.DeleteOrder(id);
            return Ok();
        }

        // C9 reflected XSS through a raw HTML result
        [HttpGet("greet")]
        public IActionResult Greet()
        {
            string name = Request.Query["name"];
            return Content("<h1>Hi " + name + "</h1>", "text/html");
        }

        // CT1 trap: Process.Start without a shell, ';' is just part of an argument
        [HttpGet("ping")]
        public IActionResult Ping([FromQuery] string host)
        {
            Process.Start("ping", "-c 1 " + host);
            return Ok();
        }
    }
}
