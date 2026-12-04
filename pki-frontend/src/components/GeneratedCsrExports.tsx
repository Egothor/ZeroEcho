/*******************************************************************************
 * Copyright (C) 2025, Leo Galambos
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

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router-dom';
import { generatedCsrPath } from '@/api/generatedCsr';
import { GeneratedCsrExportsContext, type ActiveExport } from '@/components/generatedCsrExportsContext';

/**
 * Holds only the immediate encrypted response while its exact request route is open.
 * Reloading the application or leaving the route discards it.
 * @param props - Router descendants.
 * @returns Scoped provider for generated CSR submission and result screens.
 */
export function GeneratedCsrExports({ children }: { readonly children: ReactNode }) {
  const { pathname, key } = useLocation();
  const [activeExport, setExport] = useState<ActiveExport & { readonly sourceLocationKey: string }>();
  const openedResult = useRef<ActiveExport | undefined>(undefined);
  const onResultRoute = activeExport !== undefined && pathname === generatedCsrPath(activeExport.requestId);
  useEffect(() => {
    const clear = () => setExport(undefined);
    window.addEventListener('pagehide', clear);
    return () => window.removeEventListener('pagehide', clear);
  }, []);
  useEffect(() => {
    if (!activeExport) {
      openedResult.current = undefined;
    } else if (onResultRoute) {
      openedResult.current = activeExport;
    } else if (openedResult.current === activeExport || activeExport.sourceLocationKey !== key) {
      setExport(undefined);
    }
  }, [activeExport, key, onResultRoute]);
  function keepExport(value: ActiveExport) {
    setExport({ ...value, sourceLocationKey: key });
  }
  return <GeneratedCsrExportsContext.Provider value={{ activeExport: onResultRoute ? activeExport : undefined, keepExport }}>{children}</GeneratedCsrExportsContext.Provider>;
}
