// Copyright (c) 2025 Fraunhofer AISEC
// Fraunhofer-Gesellschaft zur Foerderung der angewandten Forschung e.V.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package verifier

import (
	"fmt"
	"reflect"
	"strings"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/measure"
	"github.com/opencontainers/runtime-spec/specs-go"
)

func ConvertSpec(s ar.Serializer, spec *specs.Spec) (map[string]interface{}, error) {

	data, err := s.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal config: %w", err)
	}

	// Sort unordered arrays into canonical order so validation compares reference
	// and measurement in the same form.
	var sorted specs.Spec
	if err := s.Unmarshal(data, &sorted); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config for canonical sort: %w", err)
	}
	measure.SortSpec(&sorted)
	data, err = s.Marshal(&sorted)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal sorted config: %w", err)
	}

	conv := make(map[string]interface{})
	err = s.Unmarshal(data, &conv)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal config to map: %w", err)
	}

	return conv, nil
}

func ValidateConfig(reference, measurement, rules map[string]interface{}) error {

	log.Tracef("Running recursive config validation..")

	// Ensure all fields in the reference config have a corresponding measurement value
	// according to the rules defined in the rules config
	for key, refValue := range reference {

		// Get rules and measurement property for reference property
		rule, ruleExists := rules[key]
		measureValue, measurementExists := measurement[key]

		if !ruleExists {
			// If no rule is defined, treat the value as mandatory, i.e., enforce exact match
			log.Tracef(" No rule defined for field %q", key)
			if !reflect.DeepEqual(refValue, measureValue) {
				switch measureValue.(type) {
				case string, int, bool:
					log.Tracef(" Field %q does not match reference: %v vs %v", key, measureValue, refValue)
				default:
					log.Tracef(" Field %q does not match reference", key)
				}
				return fmt.Errorf(" field %q is implicitly mandatory and does not match reference", key)
			} else {
				switch measureValue.(type) {
				case string, int, bool:
					log.Tracef(" Field %q matches reference: %v", key, measureValue)
				default:
					log.Tracef(" Field %q matches reference", key)
				}
			}
		} else {

			// Else validate based on the rule
			switch ruleType := rule.(type) {
			case string: // Rule specifies a JSON scalar or array of scalars

				log.Debugf(" Rule %v defined for scalar field %q", rule, key)

				if strings.HasPrefix(ruleType, "replace:") || strings.HasPrefix(ruleType, "additional:") {
					err := applyEnvRules(ruleType, key, refValue, measureValue)
					if err != nil {
						return err
					}
					continue
				}

				// Additional is handled in own loop
				if rule != "mandatory" && rule != "optional" && rule != "modifiable" &&
					rule != "subset" {
					return fmt.Errorf(" unsupported rule type: %v", rule)
				}

				if reflect.DeepEqual(refValue, measureValue) {
					log.Tracef(" Field %q is %v and matches reference", key, rule)
					continue
				}
				if ruleType == "optional" {
					if !measurementExists {
						log.Tracef(" Field %q is optional and missing in target config", key)
						continue
					} else {
						return fmt.Errorf(" field %q is optional, present, and has different value %v (vs. %v)",
							key, measureValue, refValue)
					}
				} else if ruleType == "modifiable" {
					log.Tracef(" Field %q is %v and was modified (%v to %v)",
						key, rule, refValue, measureValue)
					continue
				} else if ruleType == "subset" {
					refArr, refOk := refValue.([]interface{})
					measurementArr, measurementOk := measureValue.([]interface{})
					if !refOk || !measurementOk {
						return fmt.Errorf(" fields %q must be JSON array type: ref: %T, meas: %T",
							key, refValue, measureValue)
					}
					if isSubset(measurementArr, refArr) {
						log.Tracef(" Field %q is subset of reference", key)
						continue
					} else {
						return fmt.Errorf(" field %q is not a subset (%v vs. %v)",
							key, refValue, measureValue)
					}
				}

			case []interface{}: // Rule specifies a JSON array of nested objects
				log.Debugf(" Rules defined for array %v", key)

				refArr, refOk := refValue.([]interface{})
				measurementArr, measurementOk := measureValue.([]interface{})
				if !refOk || !measurementOk {
					return fmt.Errorf(" nested array field %q must be a JSON object: ref: %v, meas: %v",
						key, refOk, measurementOk)
				}
				if len(ruleType) > len(refArr) || len(ruleType) > len(measurementArr) {
					return fmt.Errorf(" field %q has %v elements, but rule has %v elements",
						key, len(refArr), len(ruleType))
				}
				if len(measurementArr) != len(refArr) {
					return fmt.Errorf(" field %q has %v elements, but reference has %v elements",
						key, len(measurementArr), len(refArr))
				}

				for i := range refArr {

					if i >= len(ruleType) {
						log.Tracef(" No rule defined for array element %v: %v, implicit mandatory",
							key, i)
						if reflect.DeepEqual(refArr[i], measurementArr[i]) {
							log.Tracef(" Array element %v matches reference", i)
							continue
						} else {
							return fmt.Errorf(" array element %v must match reference (%v vs. %v)",
								i, measurementArr[i], refArr[i])
						}
					}

					switch innerRuleType := ruleType[i].(type) {
					case map[string]interface{}:
						refElem, ok := refArr[i].(map[string]interface{})
						if !ok {
							return fmt.Errorf(" nested ref array field elements in %q must be JSON objects",
								key)
						}
						measElem, ok := measurementArr[i].(map[string]interface{})
						if !ok {
							return fmt.Errorf(" nested array field elements in %v must be JSON objects",
								key)
						}
						err := ValidateConfig(refElem, measElem, innerRuleType)
						if err != nil {
							return fmt.Errorf("failed to validate config: %w", err)
						}
					default:
						return fmt.Errorf(" unsupported rule type for array element %v of %q: %v",
							i, key, innerRuleType)
					}
				}
				continue

			case map[string]interface{}: // Rule specifies a nested JSON object
				log.Debugf(" Rules defined for nested object %v", key)
				refMap, refOk := refValue.(map[string]interface{})
				measurementMap, measurementOk := measureValue.(map[string]interface{})
				if !refOk || !measurementOk {
					return fmt.Errorf(" nested field %q must be a JSON object", key)
				}
				err := ValidateConfig(refMap, measurementMap, ruleType)
				if err != nil {
					return fmt.Errorf("failed to validate config: %w", err)
				}
				continue

			default:
				log.Warnf(" Unsupported rule type: %v", ruleType)

			}

			return fmt.Errorf(" field %q is %v and does not match reference (%v vs. %v)",
				key, rule, measureValue, refValue)
		}
	}

	// Ensure all fields in the measurement config are in the reference config or marked as additional
	for key := range measurement {
		// If the measurement key exists in the reference, it has already been validated
		err := checkAdditionalKey(key, reference, measurement, rules)
		if err != nil {
			return fmt.Errorf(" %w", err)
		}
	}

	log.Tracef("Returning from recursive validation")

	return nil
}

func checkAdditionalKey(key string, reference, measurement, rules map[string]interface{}) error {
	if _, exists := reference[key]; !exists {
		// If it does not exist, there must be an additional rule defined for the key
		rule, ruleExists := rules[key]
		if !ruleExists {
			return fmt.Errorf("unexpected field %q found in measurement config", key)
		}
		switch ruleType := rule.(type) {
		case string:
			// Check if an "additional" rule was defined
			ruleParts := strings.SplitN(ruleType, ":", 2)
			if ruleParts[0] != "additional" {
				return fmt.Errorf("measurement-only key %v is not defined as additional (%v)", key, ruleType)
			}
			// Check if specific additional values have been specified
			if len(ruleParts) == 2 {
				if ruleParts[1] != measurement[key] {
					return fmt.Errorf("additional measurement-only key %v does not have value %v (%v)",
						key, measurement[key], ruleParts[1])
				}
				log.Tracef("Allow additional measurement-only key %v with specific value %v", key, ruleParts[1])
			} else {
				log.Tracef("Allow additional measurement-only key %v with arbitrary value", key)
			}
		default:
			return fmt.Errorf("unsupported rule type for measurement-only key %v: %v", key, ruleType)
		}
	}
	return nil
}

// applyEnvRules handles "replace:" and "additional:" rules for string arrays.
// Rules can be combined with ";", e.g. "replace:TOKEN=*;additional:SECRET=*".
// Replace swaps measurement values with reference values for matching keys.
// Additional strips measurement entries not present in the reference.
func applyEnvRules(rule, field string, refValue, measureValue interface{}) error {
	replaceKeys := make(map[string]bool)
	additionalKeys := make(map[string]string)

	for _, part := range strings.Split(rule, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "replace:") {
			for _, pattern := range strings.Split(strings.TrimPrefix(part, "replace:"), ",") {
				key, _, ok := strings.Cut(pattern, "=")
				if !ok || key == "" {
					return fmt.Errorf(" invalid replace pattern %q for field %q", pattern, field)
				}
				replaceKeys[key] = true
			}
		} else if strings.HasPrefix(part, "additional:") {
			for _, pattern := range strings.Split(strings.TrimPrefix(part, "additional:"), ",") {
				key, val, ok := strings.Cut(pattern, "=")
				if !ok || key == "" {
					return fmt.Errorf(" invalid additional pattern %q for field %q", pattern, field)
				}
				additionalKeys[key] = val
			}
		}
	}

	refArr, refOk := refValue.([]interface{})
	measArr, measOk := measureValue.([]interface{})
	if !refOk || !measOk {
		return fmt.Errorf(" field %q must be a JSON array for env rules: ref: %T, meas: %T",
			field, refValue, measureValue)
	}

	// Build key:entry map from reference array
	refByKey := make(map[string]interface{})
	for _, entry := range refArr {
		s, ok := entry.(string)
		if !ok {
			continue
		}
		key, _, _ := strings.Cut(s, "=")
		refByKey[key] = entry
	}

	// Process measurement entries: replace wildcards, strip additional
	processed := make([]interface{}, 0, len(measArr))
	for _, entry := range measArr {
		s, ok := entry.(string)
		if !ok {
			processed = append(processed, entry)
			continue
		}
		key, val, _ := strings.Cut(s, "=")

		if replaceKeys[key] {
			if refEntry, exists := refByKey[key]; exists {
				log.Tracef(" Replacing measurement entry %q with reference value for key %q", s, key)
				processed = append(processed, refEntry)
			} else {
				processed = append(processed, entry)
			}
			continue
		}

		if expectedVal, isAdditional := additionalKeys[key]; isAdditional {
			if _, inRef := refByKey[key]; !inRef {
				if expectedVal != "*" && val != expectedVal {
					return fmt.Errorf(" additional env var %q has value %q, expected %q",
						key, val, expectedVal)
				}
				log.Tracef(" Allowing additional measurement entry %q for key %q", s, key)
				continue
			}
		}

		processed = append(processed, entry)
	}

	if !reflect.DeepEqual(refArr, processed) {
		return fmt.Errorf(" field %q does not match reference after applying env rules", field)
	}

	log.Tracef(" Field %q matches reference after env rules", field)
	return nil
}

func labelWildcardEnv(ctrData *ar.CtrData, rules map[string]interface{}) *ar.CtrData {
	if ctrData == nil || ctrData.OciSpec == nil || rules == nil {
		return ctrData
	}
	processRules, ok := rules["process"].(map[string]interface{})
	if !ok {
		return ctrData
	}
	envRule, ok := processRules["env"].(string)
	if !ok {
		return ctrData
	}

	wildcardKeys := make(map[string]bool)
	for _, part := range strings.Split(envRule, ";") {
		part = strings.TrimSpace(part)
		var patterns string
		if strings.HasPrefix(part, "replace:") {
			patterns = strings.TrimPrefix(part, "replace:")
		} else if strings.HasPrefix(part, "additional:") {
			patterns = strings.TrimPrefix(part, "additional:")
		} else {
			continue
		}
		for _, p := range strings.Split(patterns, ",") {
			key, _, _ := strings.Cut(p, "=")
			if key != "" {
				wildcardKeys[key] = true
			}
		}
	}
	if len(wildcardKeys) == 0 {
		return ctrData
	}

	spec := *ctrData.OciSpec
	if spec.Process != nil {
		p := *spec.Process
		p.Env = make([]string, len(spec.Process.Env))
		copy(p.Env, spec.Process.Env)
		for i, e := range p.Env {
			key, _, _ := strings.Cut(e, "=")
			if wildcardKeys[key] {
				p.Env[i] = key + "=*"
			}
		}
		spec.Process = &p
	}

	c := *ctrData
	c.OciSpec = &spec
	return &c
}

func redactEnv(ctrData *ar.CtrData) *ar.CtrData {
	if ctrData == nil || ctrData.OciSpec == nil || ctrData.OciSpec.Process == nil {
		return ctrData
	}

	spec := *ctrData.OciSpec
	p := *spec.Process
	p.Env = make([]string, len(spec.Process.Env))
	for i, e := range spec.Process.Env {
		key, _, _ := strings.Cut(e, "=")
		p.Env[i] = key + "=<redacted>"
	}
	spec.Process = &p

	c := *ctrData
	c.OciSpec = &spec
	return &c
}

// isSubset checks if a slice is a subset of another slice
func isSubset(subset, superset []interface{}) bool {
	for _, subElem := range subset {
		found := false
		for _, superElem := range superset {
			if reflect.DeepEqual(subElem, superElem) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
