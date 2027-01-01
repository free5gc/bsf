package context

import (
	"regexp"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"

	"github.com/free5gc/openapi/models"
)

func TestQueryPcfBindingsSDCase(t *testing.T) {
	for _, tc := range []struct {
		stored, query string
		want          bool
	}{
		{"0a0bc1", "0A0BC1", true},
		{"ABCDEF", "abcdef", true},
		{"AbCdEf", "aBcDeF", true},
		{"ABCDEF", "abcdee", false},
		{"", "", true},
		{"", "000000", false},
		{"ABCDEF", "", false},
		{"ABC", "abc", false},
		{"GABCDE", "gabcde", false},
	} {
		binding := &PcfBinding{Snssai: &models.Snssai{Sst: 1, Sd: tc.stored}}
		query := &models.Snssai{Sst: 1, Sd: tc.query}
		c := BSFContext{PcfBindings: map[string]*PcfBinding{
			"target":        binding,
			"other SST":     {Snssai: &models.Snssai{Sst: 2, Sd: tc.query}},
			"missing slice": {},
		}}
		got := c.QueryPcfBindings("", "", "", "", "", "", "", query)
		if (tc.want && (len(got) != 1 || got[0] != binding)) || (!tc.want && len(got) != 0) {
			t.Errorf("stored %q, query %q: got %v, want target match %t", tc.stored, tc.query, got, tc.want)
		}
	}
}

func TestMongoSnssaiSDFilter(t *testing.T) {
	filter := bson.M{}
	slice := &models.Snssai{Sst: 1, Sd: "0a0Bc1"}
	addSnssaiFilter(filter, slice)
	rx, ok := filter["snssai.sd"].(primitive.Regex)
	if !ok || rx.Options != "i" || filter["snssai.sst"] != slice.Sst {
		t.Fatalf("unexpected filter: %v", filter)
	}
	re := regexp.MustCompile("(?i)" + rx.Pattern)
	if !re.MatchString("0A0bC1") || re.MatchString("0A0BC2") || re.MatchString("10A0BC1") || re.MatchString("0A0BC10") {
		t.Errorf("expected exact case-insensitive SD match, got %v", rx)
	}

	filter = bson.M{}
	addSnssaiFilter(filter, &models.Snssai{Sst: 1})
	if len(filter) != 1 || filter["snssai.sst"] != slice.Sst {
		t.Errorf("expected SST-only filter, got %v", filter)
	}
	addSnssaiFilter(filter, &models.Snssai{Sst: 1, Sd: "0a0b.*"})
	if filter["snssai.sd"] != "0a0b.*" {
		t.Errorf("expected literal non-hex SD, got %v", filter)
	}
}
