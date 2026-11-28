// Line numbers of server entries in a config file, so SARIF can point at the entry a finding is
// about (SRS 5.3: config file target → physicalLocation with file and line). The JSON is walked
// token by token, because encoding/json does not report positions; the line is the one holding
// the server's name key. The input is already plain JSON (stripJSONC keeps newlines in place).

package target

import (
	"bytes"
	"encoding/json"
)

var serverGroups = map[string]bool{"/mcpServers": true, "/servers": true, "/mcp/servers": true}

type lineFinder struct {
	data  []byte
	dec   *json.Decoder
	lines map[string]int
}

func serverLines(data []byte) (map[string]int, error) {
	f := &lineFinder{data: data, dec: json.NewDecoder(bytes.NewReader(data)), lines: map[string]int{}}
	if err := f.value(""); err != nil {
		return nil, err
	}
	return f.lines, nil
}

func (f *lineFinder) value(path string) error {
	tok, err := f.dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		return f.object(path)
	case json.Delim('['):
		return f.array(path)
	default:
		return nil
	}
}

func (f *lineFinder) object(path string) error {
	for f.dec.More() {
		tok, err := f.dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if serverGroups[path] {
			f.lines[key] = 1 + bytes.Count(f.data[:f.dec.InputOffset()], []byte("\n"))
		}
		if err := f.value(path + "/" + key); err != nil {
			return err
		}
	}
	_, err := f.dec.Token()
	return err
}

func (f *lineFinder) array(path string) error {
	for f.dec.More() {
		if err := f.value(path + "[]"); err != nil {
			return err
		}
	}
	_, err := f.dec.Token()
	return err
}
