// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
// Anti false-UNSAT suite, Java part: switch fall-through.
package com.acme;

import java.nio.file.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class TrapsController {
    // T20 path traversal through a switch fall-through: 'C' runs the code of case 'D'
    @GetMapping("/t20")
    public String t20(@RequestParam String name) throws Exception {
        String bar;
        char target = "ABC".charAt(2);
        switch (target) {
            case 'A':
                bar = "a.txt";
                break;
            case 'C':
            case 'D':
                bar = name;
                break;
            default:
                bar = "b.txt";
                break;
        }
        return new String(Files.readAllBytes(Paths.get("/srv/files/" + bar)));
    }

    // S20 safe: the constant selects a branch that uses a constant
    @GetMapping("/s20")
    public String s20(@RequestParam String name) throws Exception {
        String bar;
        char target = "ABC".charAt(1);
        switch (target) {
            case 'A':
            case 'C':
                bar = name;
                break;
            case 'B':
                bar = "b.txt";
                break;
            default:
                bar = name;
                break;
        }
        return new String(Files.readAllBytes(Paths.get("/srv/files/" + bar)));
    }
}
