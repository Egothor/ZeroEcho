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
package zeroecho;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import org.apache.commons.cli.AlreadySelectedException;
import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.MissingArgumentException;
import org.apache.commons.cli.MissingOptionException;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;
import org.apache.commons.cli.ParseException;
import org.apache.commons.cli.UnrecognizedOptionException;
import org.apache.commons.cli.help.HelpFormatter;
import zeroecho.stegano.cli.SteganoCli;
import zeroecho.pki.cli.PkiCli;
import zeroecho.sdk.util.BouncyCastleActivator;

/** Selects a family and adapts positional operation names to its existing options. */
final class CliDispatch {
    record Result(int status, boolean legacyFooter) {}

    private record Operation(String name, boolean input, boolean noArguments) {
        String synopsis() {
            return name + (input ? " INPUT" : "");
        }
    }

    private record Family(String name, String alias, String description, Consumer<Options> define,
            Handler handler, List<Operation> operations) {
        Options options() {
            Options options = new Options();
            define.accept(options);
            return options;
        }

        boolean matches(String token) {
            return name.equals(token) || alias.equals(token) || ("--" + name).equals(token);
        }
    }

    @FunctionalInterface
    private interface Handler {
        int run(CommandLine command) throws ParseException, IOException, GeneralSecurityException;
    }

    private static final List<Operation> FILE_OPERATIONS = List.of(
            new Operation("encrypt", true, false), new Operation("decrypt", true, false));
    private static final List<Family> FAMILIES = List.of(
            new Family("guard", "-G", "multi-recipient encryption and decryption",
                Guard::defineOptions, command -> Guard.execute(command, KeyringUnlocks.console()), FILE_OPERATIONS),
            new Family("ksm", "-K", "keyring management", KeyStoreManagement::defineOptions,
                command -> KeyStoreManagement.execute(command, KeyringUnlocks.console()), List.of(new Operation("list-algorithms", false, true),
                    new Operation("list-aliases", false, false), new Operation("generate", false, false))),
            new Family("kem", "-E", "KEM encryption and decryption", Kem::defineOptions, command -> Kem.execute(command, KeyringUnlocks.console()),
                List.of(new Operation("list-kems", false, true), FILE_OPERATIONS.get(0), FILE_OPERATIONS.get(1))),
            new Family("covert", "-C", "JPEG EXIF payload channel", CovertCommand::defineOptions, CovertCommand::execute,
                List.of(new Operation("embed", false, false), new Operation("extract", false, false))),
            new Family("tag", "-T", "digest and signature trailers", Tag::defineOptions, command -> Tag.execute(command, KeyringUnlocks.console()),
                List.of(new Operation("produce", false, false), new Operation("verify", false, false))));

    private CliDispatch() {}

    static Result execute(String[] args) throws IOException {
        if (args.length == 0 || (args.length == 1 && (helpFlag(args[0]) || "help".equals(args[0])))) {
            rootHelp();
            return new Result(0, false);
        }
        if ("help".equals(args[0])) {
            String[] path = Arrays.copyOfRange(args, 1, args.length + 1);
            path[path.length - 1] = "--help";
            return execute(path);
        }
        String[] tail = Arrays.copyOfRange(args, 1, args.length);
        if ("pki".equals(args[0])) {
            return new Result(PkiCli.execute(tail, System.out), false);
        }
        if ("stegano".equals(args[0])) {
            return new Result(SteganoCli.run(tail, System.in, System.out, System.err), false);
        }
        for (Family family : FAMILIES) {
            if (family.matches(args[0])) {
                return family(family, tail, !family.name().equals(args[0]));
            }
        }
        System.err.println("Unknown command or option. Run zeroecho --help.");
        return new Result(1, false);
    }

    private static Result family(Family family, String[] tail, boolean legacy) throws IOException {
        Operation operation = tail.length == 0 ? null : identify(family, tail[0]);
        if (tail.length == 0 || hasHelp(tail) || (tail.length == 1 && operation != null && !operation.noArguments())) {
            if (tail.length > 0 && !tail[0].startsWith("-") && operation == null) {
                return invalid(family);
            }
            showHelp(family, operation == null ? optionOperation(family, tail) : operation);
            return new Result(0, false);
        }
        if (operation == null && !tail[0].startsWith("-")) {
            return invalid(family);
        }
        String[] translated = operation == null ? tail : translate(family, operation, tail);
        boolean footer = legacy;
        try {
            // Validate syntax and track the output mode before any cryptographic initialization.
            CommandLine parsed = DefaultParser.builder().setAllowPartialMatching(legacy).get()
                    .parse(family.options(), translated);
            if (!parsed.getArgList().isEmpty() || (operation != null && repeatedSelector(family, parsed))) {
                return invalid(family);
            }
            if (family.name().equals("tag") && "-".equals(parsed.getOptionValue("out"))) {
                footer = false;
            }
            BouncyCastleActivator.init();
            return new Result(family.handler().run(parsed), footer);
        } catch (MissingArgumentException failure) {
            return invalid(family, "An option requires a value.");
        } catch (MissingOptionException failure) {
            return invalid(family, "A required operation or option is missing.");
        } catch (AlreadySelectedException failure) {
            return invalid(family, "Mutually exclusive options were selected.");
        } catch (UnrecognizedOptionException failure) {
            return invalid(family, "An option is unknown.");
        } catch (ParseException | IllegalArgumentException failure) {
            return invalid(family);
        } catch (GeneralSecurityException failure) {
            System.err.println("Security operation failed.");
            return new Result(1, footer);
        } catch (IOException failure) {
            System.err.println("Input or output failed.");
            return new Result(-1, footer);
        }
    }

    private static boolean repeatedSelector(Family family, CommandLine parsed) {
        return Arrays.stream(parsed.getOptions()).map(Option::getLongOpt)
                .filter(name -> family.name().equals("tag") ? "mode".equals(name) : identify(family, name) != null)
                .count() > 1;
    }

    private static String[] translate(Family family, Operation operation, String[] tail) {
        if (!family.name().equals("tag")) {
            String[] translated = tail.clone();
            translated[0] = "--" + operation.name();
            return translated;
        }
        String[] translated = new String[tail.length + 1];
        translated[0] = "--mode";
        System.arraycopy(tail, 0, translated, 1, tail.length);
        return translated;
    }

    private static Operation identify(Family family, String name) {
        return family.operations().stream().filter(operation -> operation.name().equals(name)).findFirst().orElse(null);
    }

    private static Operation optionOperation(Family family, String[] tail) {
        if (tail.length == 0 || !tail[0].startsWith("-")) {
            return null;
        }
        String[] parts = tail[0].split("=", 2);
        Option option = family.options().getOption(parts[0]);
        if (option == null) {
            return null;
        }
        if (family.name().equals("tag") && "mode".equals(option.getLongOpt())) {
            return identify(family, parts.length == 2 ? parts[1] : tail.length > 1 ? tail[1] : "");
        }
        return identify(family, option.getLongOpt());
    }

    private static boolean hasHelp(String[] tail) {
        for (String token : tail) {
            if ("--".equals(token)) {
                return false;
            }
            if (helpFlag(token)) {
                return true;
            }
        }
        return false;
    }

    private static boolean helpFlag(String token) {
        return "-h".equals(token) || "--help".equals(token);
    }

    private static Result invalid(Family family) {
        return invalid(family, "Invalid " + family.name() + " invocation.");
    }

    private static Result invalid(Family family, String reason) {
        System.err.println(reason + " Run zeroecho " + family.name() + " --help.");
        return new Result(1, false);
    }

    private static void rootHelp() {
        System.out.println("Usage: zeroecho COMMAND [OPERATION] [OPTIONS]");
        System.out.println("Commands:");
        for (Family family : FAMILIES) {
            System.out.printf("  %-8s %s%n", family.name(), family.description());
        }
        System.out.println("  pki      local or remote PKI operations");
        System.out.println("  stegano  image steganography and carrier assessment");
        System.out.println("Run zeroecho COMMAND --help to discover operations.");
    }

    private static void showHelp(Family family, Operation operation) throws IOException {
        String prefix = "zeroecho " + family.name();
        if (operation == null) {
            System.out.println("Operations:");
            for (Operation candidate : family.operations()) {
                System.out.println("  " + prefix + " " + candidate.synopsis());
            }
        }
        String usage = prefix + (operation == null ? " OPERATION" : " " + operation.synopsis()) + " [OPTIONS]";
        HelpFormatter.builder().get().printHelp(usage, family.description(), family.options(),
                "Use -h or --help for this command.", false);
    }
}
