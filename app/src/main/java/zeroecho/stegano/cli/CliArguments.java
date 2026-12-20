/* *****************************************************************************
 * Copyright (C) 2026, Leo Galambos
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. All advertising materials mentioning features or use of this software must
 *    display the following acknowledgement:
 *    This product includes software developed by the Egothor project.
 *
 * 4. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 ******************************************************************************/
package zeroecho.stegano.cli;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Parser for the fixed, dependency-free command grammar. */
record CliArguments(Command command, Map<String, String> options, Command helpFor) {
    private static final String JSON = "--json";
    private static final String CARRIER = "--carrier";
    private static final String STDIO = "-";

    /** Supported commands and their option grammar. */
    /* default */ enum Command {
        LIST("list", "", List.of(), List.of(), JSON),
        INFO("info", "--method ID", List.of("--method"), List.of(), JSON),
        EMBED("embed", "--method ID --carrier PATH --payload PATH --output PATH",
                List.of("--method", CARRIER, "--payload", "--output"), List.of(), "--force"),
        EXTRACT("extract", "--method ID --carrier PATH --output PATH",
                List.of("--method", CARRIER, "--output"), List.of(), "--force"),
        CAPACITY("capacity", "--method ID [--carrier PATH]", List.of("--method"), List.of(CARRIER), JSON),
        INSPECT("inspect", "--carrier PATH", List.of(CARRIER), List.of(), JSON),
        STATISTICS("statistics", "--carrier PATH [--features LIST]",
                List.of(CARRIER), List.of("--features"), JSON),
        COMPARE("compare", "--reference PATH --modified PATH", List.of("--reference", "--modified"), List.of(), JSON),
        HELP("help", "[COMMAND]", List.of(), List.of(), ""),
        VERSION("version", "", List.of(), List.of(), "");

        /* default */ final String name;
        /* default */ final String usage;
        /* default */ final List<String> required;
        /* default */ final List<String> optional;
        /* default */ final String flag;

        Command(String name, String usage, List<String> required, List<String> optional, String flag) {
            this.name = name;
            this.usage = usage;
            this.required = required;
            this.optional = optional;
            this.flag = flag;
        }

        /* default */ static Command named(String name) throws SteganoCli.Failure {
            for (Command command : values()) {
                if (command.name.equals(name)) {
                    return command;
                }
            }
            throw new SteganoCli.Failure(2, "Unknown command. Run zeroecho stegano help.");
        }
    }

    /* default */ static CliArguments parse(String... args) throws SteganoCli.Failure {
        if (args.length == 0 || (args.length == 1 && isHelp(args[0]))) {
            return new CliArguments(Command.HELP, Map.of(), null);
        }
        if (args.length == 1 && "--version".equals(args[0])) {
            return new CliArguments(Command.VERSION, Map.of(), null);
        }
        Command command = Command.named(args[0]);
        if (command == Command.HELP && args.length <= 2) {
            return new CliArguments(command, Map.of(), args.length == 2 ? Command.named(args[1]) : null);
        }
        if ((args.length == 1 && !command.required.isEmpty())
                || java.util.Arrays.stream(args).skip(1).anyMatch(CliArguments::isHelp)) {
            return new CliArguments(Command.HELP, Map.of(), command);
        }
        Map<String, String> options = parseOptions(command, args);
        validateInputs(command, options);
        return new CliArguments(command, Map.copyOf(options), null);
    }

    private static Map<String, String> parseOptions(Command command, String... args) throws SteganoCli.Failure {
        Map<String, String> options = new LinkedHashMap<>();
        int index = 1;
        while (index < args.length) {
            String name = args[index++];
            if (!options.containsKey(name) && name.equals(command.flag) && !name.isEmpty()) {
                options.put(name, "true");
            } else if (!options.containsKey(name) && acceptsValue(command, name)
                    && index < args.length && !args[index].isEmpty() && !args[index].startsWith("--")) {
                options.put(name, args[index++]);
            } else {
                throw new SteganoCli.Failure(2, "Unexpected, duplicate or incomplete option. Run help " + command.name + ".");
            }
        }
        return options;
    }

    private static boolean acceptsValue(Command command, String name) {
        return command.required.contains(name) || command.optional.contains(name);
    }

    private static void validateInputs(Command command, Map<String, String> options) throws SteganoCli.Failure {
        if (!options.keySet().containsAll(command.required)) {
            throw new SteganoCli.Failure(2, "A required option is missing. Run help " + command.name + ".");
        }
        int standardInputs = 0;
        for (String name : List.of(CARRIER, "--payload", "--reference", "--modified")) {
            if (STDIO.equals(options.get(name))) {
                standardInputs++;
            }
        }
        if (standardInputs > 1 || (STDIO.equals(options.get("--output")) && options.containsKey("--force"))) {
            throw new SteganoCli.Failure(2, "Use at most one standard input and use --force only with a file output.");
        }
    }

    /* default */ String value(String option) {
        return options.get(option);
    }

    /* default */ boolean has(String flag) {
        return options.containsKey(flag);
    }

    private static boolean isHelp(String argument) {
        return "-h".equals(argument) || "--help".equals(argument);
    }
}
