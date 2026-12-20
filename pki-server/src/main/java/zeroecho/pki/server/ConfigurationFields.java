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
package zeroecho.pki.server;

import zeroecho.pki.application.PkiOperationValue;

import java.net.URI;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Provides typed access to a JSON object while tracking consumed configuration fields.
 *
 * <p>Tracks consumed properties so that unknown or unused configuration fields can be rejected.
 */
final class ConfigurationFields {
    private final Map<String, PkiOperationValue> values;
    private final String location;
    private final Set<String> consumed = new LinkedHashSet<>();

    private ConfigurationFields(Map<String, PkiOperationValue> values, String location) {
        this.values = values;
        this.location = location;
    }

    /* default */ static ConfigurationFields of(PkiOperationValue value) {
        return of(value, "$");
    }

    private static ConfigurationFields of(PkiOperationValue value, String location) {
        if (!(value instanceof PkiOperationValue.ObjectValue object)) {
            throw invalid(location, "must be a JSON object");
        }
        return new ConfigurationFields(object.fields(), location);
    }

    /* default */ void exact(String... names) {
        allowed(Set.of(names));
        for (String name : names) {
            if (!values.containsKey(name)) {
                throw invalid(field(name), "required field is missing");
            }
        }
    }

    /* default */ void allowed(Set<String> names) {
        values.keySet().stream().filter(name -> !names.contains(name)).sorted().findFirst()
                .ifPresent(name -> { throw invalid(field(name), "unknown field"); });
    }

    /* default */ String text(String name) {
        consumed.add(name);
        PkiOperationValue value = require(name);
        if (!(value instanceof PkiOperationValue.Text text)) {
            throw invalid(field(name), "must be a JSON string");
        }
        return text.value();
    }

    /* default */ Optional<String> optionalText(String name) {
        if (!values.containsKey(name)) {
            return Optional.empty();
        }
        return Optional.of(text(name));
    }

    /* default */ int integer(String name) {
        long value = longValue(name);
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            throw invalid(field(name), "integer is outside the 32-bit range");
        }
        return (int) value;
    }

    /* default */ Optional<Integer> optionalInteger(String name) {
        return values.containsKey(name) ? Optional.of(integer(name)) : Optional.empty();
    }

    /* default */ long longValue(String name) {
        consumed.add(name);
        PkiOperationValue value = require(name);
        if (!(value instanceof PkiOperationValue.IntegerValue integer)) {
            throw invalid(field(name), "must be a JSON integer");
        }
        return integer.value();
    }

    /* default */ Optional<Long> optionalLong(String name) {
        if (!values.containsKey(name)) {
            return Optional.empty();
        }
        return Optional.of(longValue(name));
    }

    /* default */ boolean bool(String name) {
        consumed.add(name);
        PkiOperationValue value = require(name);
        if (!(value instanceof PkiOperationValue.BooleanValue bool)) {
            throw invalid(field(name), "must be a JSON boolean");
        }
        return bool.value();
    }

    /* default */ ConfigurationFields object(String name) {
        consumed.add(name);
        return of(require(name), field(name));
    }

    /* default */ Optional<ConfigurationFields> optionalObject(String name) {
        if (!values.containsKey(name)) {
            return Optional.empty();
        }
        return Optional.of(object(name));
    }

    /* default */ List<PkiOperationValue> list(String name) {
        consumed.add(name);
        PkiOperationValue value = require(name);
        if (!(value instanceof PkiOperationValue.ListValue list)) {
            throw invalid(field(name), "must be a JSON array");
        }
        return list.values();
    }

    /* default */ List<PkiOperationValue> optionalList(String name) {
        if (!values.containsKey(name)) {
            return List.of();
        }
        return list(name);
    }

    /** Reads an object array and retains each element's location for diagnostics. */
    /* default */ List<ConfigurationFields> objects(String name) {
        List<PkiOperationValue> items = list(name);
        List<ConfigurationFields> result = new ArrayList<>(items.size());
        for (int index = 0; index < items.size(); index++) {
            result.add(of(items.get(index), field(name) + "[" + index + "]"));
        }
        return result;
    }

    /** Reads strings from an array and identifies an incorrectly typed element by index. */
    /* default */ List<String> textList(String name) {
        List<PkiOperationValue> items = list(name);
        List<String> result = new ArrayList<>(items.size());
        for (int index = 0; index < items.size(); index++) {
            if (!(items.get(index) instanceof PkiOperationValue.Text text)) {
                throw invalid(field(name) + "[" + index + "]", "must be a JSON string");
            }
            result.add(text.value());
        }
        return result;
    }

    /** Reads a set-valued string array, rejecting the exact duplicate element by index. */
    /* default */ Set<String> uniqueStrings(String name) {
        List<String> items = textList(name);
        Set<String> result = new LinkedHashSet<>();
        for (int index = 0; index < items.size(); index++) {
            if (!result.add(items.get(index))) {
                throw invalid(field(name) + "[" + index + "]", "duplicate string value");
            }
        }
        return Set.copyOf(result);
    }

    /** Decodes a named enum field without including the submitted value in diagnostics. */
    /* default */ <E extends Enum<E>> E enumeration(String name, Class<E> type) {
        String value = text(name);
        try {
            return Enum.valueOf(type, value);
        } catch (IllegalArgumentException failure) {
            throw new IllegalArgumentException(field(name) + ": must be one of "
                    + java.util.Arrays.toString(type.getEnumConstants()), failure);
        }
    }

    /** Decodes a filesystem path without exposing the submitted path if its syntax is invalid. */
    /* default */ Path path(String name) {
        String value = text(name);
        try {
            return Path.of(value);
        } catch (InvalidPathException failure) {
            throw new IllegalArgumentException(field(name) + ": invalid filesystem path syntax", failure);
        }
    }

    /** Decodes a URI without exposing a potentially credential-bearing input. */
    /* default */ URI uri(String name) {
        String value = text(name);
        try {
            return URI.create(value);
        } catch (IllegalArgumentException failure) {
            throw new IllegalArgumentException(field(name) + ": invalid URI syntax", failure);
        }
    }

    /* default */ Map<String, PkiOperationValue> remaining() {
        return values;
    }

    /* default */ void complete() {
        values.keySet().stream().filter(name -> !consumed.contains(name)).sorted().findFirst()
                .ifPresent(name -> { throw invalid(field(name), "field is not used by this configuration"); });
    }

    private PkiOperationValue require(String name) {
        PkiOperationValue value = values.get(name);
        if (value == null) {
            throw invalid(field(name), "required field is missing");
        }
        return value;
    }

    private String field(String name) {
        // Field names, unlike values, identify the schema location. Bound untrusted names
        // so malformed keys cannot inject additional log lines or unbounded output.
        return location + "." + (name.matches("[A-Za-z0-9_.-]{1,128}") ? name : "<invalid field name>");
    }

    private static IllegalArgumentException invalid(String location, String reason) {
        return new IllegalArgumentException(location + ": " + reason);
    }
}
