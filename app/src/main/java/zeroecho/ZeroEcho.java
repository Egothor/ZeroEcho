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
import java.util.logging.Logger;

/** Entry point and in-process dispatcher for the ZeroEcho command line. */
public final class ZeroEcho {
    /** Application logger retained for API compatibility. */
    public static final Logger LOG = Logger.getLogger(ZeroEcho.class.getName());

    private ZeroEcho() {}

    /**
     * Executes a command and propagates its nonzero status to the process.
     *
     * @param args command-line arguments
     * @throws IOException if usage output fails
     */
    public static void main(String[] args) throws IOException {
        CliDispatch.Result result = CliDispatch.execute(args);
        if (result.legacyFooter()) {
            System.out.println(result.status() == 0 ? "OK" : "ERR: " + result.status());
        }
        if (result.status() != 0) {
            System.exit(result.status());
        }
    }

    /**
     * Executes a command against the current process streams without exiting.
     *
     * @param args command-line arguments
     * @return command exit status
     * @throws IOException if usage output fails
     */
    public static int mainProcess(String... args) throws IOException {
        return CliDispatch.execute(args).status();
    }
}
