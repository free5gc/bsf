package db

import (
	"bytes"
	"encoding/json"
	"errors"
)

// BindingChanges limits a PATCH to fields changed by BSF. Documents may also
// contain extension fields, including inside endpoint arrays untouched by a PATCH.
func BindingChanges(before, after *PcfBinding) (map[string]json.RawMessage, []string, error) {
	if before.BindingId != after.BindingId {
		return nil, nil, errors.New("binding ID cannot change")
	}
	oldFields, err := jsonFields(before)
	if err != nil {
		return nil, nil, err
	}
	newFields, err := jsonFields(after)
	if err != nil {
		return nil, nil, err
	}
	removed := make([]string, 0)
	for key, oldValue := range oldFields {
		if newValue, exists := newFields[key]; !exists {
			removed = append(removed, key)
		} else if bytes.Equal(oldValue, newValue) {
			delete(newFields, key)
		}
	}
	return newFields, removed, nil
}

func jsonFields(binding *PcfBinding) (map[string]json.RawMessage, error) {
	data, err := json.Marshal(binding)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	err = json.Unmarshal(data, &fields)
	return fields, err
}
