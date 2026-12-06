// SPDX-License-Identifier: Apache-2.0
/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package schema

import (
	"fmt"
	"strconv"

	"github.com/CycloneDX/sbom-utility/common"
)

// Note: Golang supports the RE2 regular exp. engine which does not support many
// features such as lookahead, lookbehind, etc.
// See: https://en.wikipedia.org/wiki/Comparison_of_regular_expression_engines
func whereFilterMatch(mapObject map[string]interface{}, whereFilters []common.WhereFilter) (match bool, err error) {
	var key string

	for _, filter := range whereFilters {

		key = filter.Key
		value, present := mapObject[key]
		getLogger().Debugf("testing object map[%s]: '%v'", key, value)

		if !present {
			match = false
			err = getLogger().Errorf("key '%s' not found ib object map", key)
			break
		}

		// Match the plain string form of the value. encoding/gob framing
		// bytes break '^' / '$' anchors and can satisfy classes such as [A-Z].
		strValue := whereFilterValueString(key, value)

		// Test that the field value matches the regex supplied in the current filter
		// Note: the regex compilation is performed during command param. processing
		if match = filter.ValueRegEx.Match([]byte(strValue)); !match {
			break
		}
	}

	return
}

// whereFilterValueString is the text a --where regex is applied to.
// Nil is treated as an empty string. JSON numbers arrive as float64.
func whereFilterValueString(key string, value interface{}) string {
	if value == nil {
		return ""
	}

	switch data := value.(type) {
	case string:
		return data
	case bool:
		return strconv.FormatBool(data)
	case int:
		return strconv.Itoa(data)
	case float64:
		// NOTE: JSON Unmarshal() always decodes JSON Numbers as "float64" type
		return strconv.FormatFloat(data, 'f', -1, 64)
	default:
		getLogger().Errorf("unhandled datatype. key=%s, value='%v', type=`%T`", key, data, data)
		return fmt.Sprint(data)
	}
}
