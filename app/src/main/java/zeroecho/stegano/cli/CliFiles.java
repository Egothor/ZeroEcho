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

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/** Owns file handles and publishes only fully written output files. */
final class CliFiles {
    private static final long MAX_OUTPUT_BYTES = 16L * 1024 * 1024;

    private CliFiles() {}

    /* default */ static Path path(String argument) {
        return "-".equals(argument) ? null : Path.of(argument).toAbsolutePath().normalize();
    }

    /* default */ static InputStream open(Path path, InputStream stdin) throws IOException {
        if (path != null && !Files.isRegularFile(path)) {
            throw new IOException("Input is not a regular file");
        }
        InputStream source = path == null ? stdin : Files.newInputStream(path);
        return new FilterInputStream(source) {
            @Override
            public int read() throws IOException {
                try {
                    return in.read();
                } catch (IOException failure) {
                    throw new InputFailure(failure);
                }
            }

            @Override
            public int read(byte[] bytes, int offset, int length) throws IOException {
                try {
                    return in.read(bytes, offset, length);
                } catch (IOException failure) {
                    throw new InputFailure(failure);
                }
            }

            @Override
            public void close() throws IOException {
                if (path != null) {
                    in.close();
                }
            }
        };
    }

    /* default */ static void validateDestination(Path destination, boolean force, Path... inputs) throws IOException {
        if (destination == null) {
            return;
        }
        if (destination.getParent() == null || !Files.isDirectory(destination.getParent())) {
            throw new IOException("Output parent is unavailable");
        }
        if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
            if (!force || !Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Output exists or is not a regular file");
            }
            for (Path input : inputs) {
                if (input != null && Files.isSameFile(input, destination)) {
                    throw new IOException("Output aliases an input");
                }
            }
        }
        for (Path input : inputs) {
            if (destination.equals(input)) {
                throw new IOException("Output aliases an input");
            }
        }
    }

    /* default */ static void publish(InputStream result, Path destination, boolean force, OutputStream stdout) throws IOException {
        if (destination == null) {
            copyBounded(result, stdout);
            flush(stdout);
            return;
        }
        Path temporary = Files.createTempFile(destination.getParent(), ".zeroecho-", ".tmp");
        try {
            try (OutputStream staging = Files.newOutputStream(temporary)) {
                copyBounded(result, staging);
            }
            if (force) {
                Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } else {
                // Publication is exclusive even if a different process creates the destination meanwhile.
                Files.createLink(destination, temporary);
            }
        } catch (UnsupportedOperationException failure) {
            throw new IOException("Filesystem does not support safe publication", failure);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void copyBounded(InputStream input, OutputStream output) throws IOException {
        byte[] buffer = new byte[8192];
        long written = 0;
        int count = input.read(buffer);
        while (count != -1) {
            if (count == 0 || count > MAX_OUTPUT_BYTES - written) {
                throw new IOException("Output exceeded its bound or stopped making progress");
            }
            output.write(buffer, 0, count);
            written += count;
            count = input.read(buffer);
        }
    }

    /* default */ static void flush(OutputStream output) throws IOException {
        output.flush();
        if (output instanceof PrintStream stream && stream.checkError()) {
            throw new IOException("Standard output write failed");
        }
    }

    /** Marks failures from the original input stream rather than the carrier codec. */
    /* default */ static final class InputFailure extends IOException {
        private static final long serialVersionUID = 1L;

        /* default */ InputFailure(IOException cause) {
            super(cause);
        }
    }
}
