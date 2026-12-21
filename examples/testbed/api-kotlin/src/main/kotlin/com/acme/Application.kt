// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
package com.acme

import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun Application.module() {
    routing {
        // K10 command injection in a Ktor route
        get("/tools/lookup") {
            val domain = call.request.queryParameters["domain"] ?: ""
            Runtime.getRuntime().exec(arrayOf("/bin/sh", "-c", "nslookup " + domain))
            call.respondText("done")
        }

        // KT4 trap: the value is converted to a number before it reaches the shell
        get("/tools/wait") {
            val seconds = call.request.queryParameters["s"]?.toInt() ?: 1
            Runtime.getRuntime().exec(arrayOf("/bin/sh", "-c", "sleep $seconds"))
            call.respondText("done")
        }

        // K11 missing authorization: this delete is outside the authenticated block
        delete("/users/{id}") {
            val id = call.parameters["id"]!!.toLong()
            UserStore.deleteUser(id)
            call.respondText("deleted")
        }

        authenticate("admin") {
            // KS7 the protected twin
            delete("/admin/users/{id}") {
                val id = call.parameters["id"]!!.toLong()
                UserStore.deleteUser(id)
                call.respondText("deleted")
            }
        }
    }
}

object UserStore {
    fun deleteUser(id: Long) {
        Db.execute("DELETE FROM users WHERE id = $id")
    }
}
