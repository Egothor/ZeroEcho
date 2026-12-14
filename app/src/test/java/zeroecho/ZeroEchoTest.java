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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;

import org.junit.jupiter.api.Test;

/**
 * Regression coverage for invalid top-level CLI invocations and their exit status.
 */
class ZeroEchoTest {

    /**
     * Checks the failure exit status for an asymmetric encryption command missing its parameters.
     *
     * @throws IOException if fixture setup, invocation, or cleanup fails
     */
    @Test
    void testAsymetricOptionWithoutParamsReturnsOne() throws IOException {
        System.out.println("testAsymetricOptionWithoutParamsReturnsOne");
        int result = ZeroEcho.mainProcess(new String[] { "-A" });
        assertEquals(1, result, "Asymetric option without parameters should return 1 (error/help)");
        System.out.println("...ok");
    }

    /**
     * Checks the failure exit status for a password encryption command missing its parameters.
     *
     * @throws IOException if fixture setup, invocation, or cleanup fails
     */
    @Test
    void testAesPswOptionWithoutParamsReturnsOne() throws IOException {
        System.out.println("testAesPswOptionWithoutParamsReturnsOne");
        int result = ZeroEcho.mainProcess(new String[] { "-P" });
        assertEquals(1, result, "AES-PSW option without parameters should return 1 (error/help)");
        System.out.println("...ok");
    }

    /**
     * Checks successful command discovery when no arguments are supplied.
     *
     * @throws IOException if fixture setup, invocation, or cleanup fails
     */
    @Test
    void testNoOptionDisplaysHelp() throws IOException {
        System.out.println("testNoOptionDisplaysHelp");
        int result = ZeroEcho.mainProcess(new String[] {});
        assertEquals(0, result, "An empty invocation should display help successfully");
        System.out.println("...ok");
    }

    /**
     * Checks the failure exit status for an unknown command option.
     *
     * @throws IOException if fixture setup, invocation, or cleanup fails
     */
    @Test
    void testInvalidOptionReturnsOne() throws IOException {
        System.out.println("testInvalidOptionReturnsOne");
        int result = ZeroEcho.mainProcess(new String[] { "-X" });
        assertEquals(1, result, "Invalid option should return 1 (error/help)");
        System.out.println("...ok");
    }
}
