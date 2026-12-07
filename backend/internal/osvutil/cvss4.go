// Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
//
// CVSS v4.0 MacroVector lookup tables and interpolation algorithm ported from
// FIRSTdotorg/cvss-v4-calculator (cvss_lookup.js, cvss_score.js,
// max_composed.js, max_severity.js).
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package osvutil

import (
	"math"
	"strings"
)

// computeCVSSv4BaseScore calculates the CVSS v4.0 score from a vector string.
// Returns -1 if the vector is malformed or missing required base metrics.
func computeCVSSv4BaseScore(vector string) float64 {
	vector = strings.TrimSuffix(strings.TrimSpace(vector), "/")
	if !strings.HasPrefix(vector, "CVSS:4.0/") {
		return -1
	}
	parts := strings.Split(vector, "/")
	if len(parts) < 12 {
		return -1
	}

	selected := map[string]string{
		"E":  "X",
		"CR": "X", "IR": "X", "AR": "X",
		"MAV": "X", "MAC": "X", "MAT": "X", "MPR": "X", "MUI": "X",
		"MVC": "X", "MVI": "X", "MVA": "X", "MSC": "X", "MSI": "X", "MSA": "X",
	}
	seen := make(map[string]bool, len(parts)-1)
	for _, p := range parts[1:] {
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			return -1
		}
		if seen[kv[0]] {
			return -1
		}
		seen[kv[0]] = true
		if !validCVSS4Metric(kv[0], kv[1]) {
			return -1
		}
		selected[kv[0]] = kv[1]
	}

	for _, req := range cvss4BaseMetrics {
		if !seen[req] {
			return -1
		}
	}

	return scoreCVSSv4(selected)
}

var cvss4BaseMetrics = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

func validCVSS4Metric(k, v string) bool {
	switch k {
	case "AV":
		return v == "N" || v == "A" || v == "L" || v == "P"
	case "MAV":
		return v == "X" || v == "N" || v == "A" || v == "L" || v == "P"
	case "AC":
		return v == "L" || v == "H"
	case "MAC":
		return v == "X" || v == "L" || v == "H"
	case "AT":
		return v == "N" || v == "P"
	case "MAT":
		return v == "X" || v == "N" || v == "P"
	case "PR":
		return v == "N" || v == "L" || v == "H"
	case "MPR":
		return v == "X" || v == "N" || v == "L" || v == "H"
	case "UI":
		return v == "N" || v == "P" || v == "A"
	case "MUI":
		return v == "X" || v == "N" || v == "P" || v == "A"
	case "VC", "VI", "VA", "SC", "SI", "SA":
		return v == "H" || v == "L" || v == "N"
	case "MVC", "MVI", "MVA", "MSC":
		return v == "X" || v == "H" || v == "L" || v == "N"
	case "MSI", "MSA":
		return v == "X" || v == "S" || v == "H" || v == "L" || v == "N"
	case "E":
		return v == "X" || v == "A" || v == "P" || v == "U"
	case "CR", "IR", "AR":
		return v == "X" || v == "H" || v == "M" || v == "L"
	case "S", "AU", "R", "V", "RE", "U":
		return true
	default:
		return false
	}
}

func cvss4Effective(selected map[string]string, metric string) string {
	val := selected[metric]
	switch metric {
	case "E":
		if val == "X" {
			return "A"
		}
	case "CR", "IR", "AR":
		if val == "X" {
			return "H"
		}
	}
	if mod, ok := selected["M"+metric]; ok && mod != "X" {
		return mod
	}
	return val
}

func cvss4MacroVector(selected map[string]string) (eq [6]int, key string) {
	av := cvss4Effective(selected, "AV")
	pr := cvss4Effective(selected, "PR")
	ui := cvss4Effective(selected, "UI")
	if av == "N" && pr == "N" && ui == "N" {
		eq[0] = 0
	} else if (av == "N" || pr == "N" || ui == "N") && av != "P" {
		eq[0] = 1
	} else {
		eq[0] = 2
	}

	ac := cvss4Effective(selected, "AC")
	at := cvss4Effective(selected, "AT")
	if ac == "L" && at == "N" {
		eq[1] = 0
	} else {
		eq[1] = 1
	}

	vc := cvss4Effective(selected, "VC")
	vi := cvss4Effective(selected, "VI")
	va := cvss4Effective(selected, "VA")
	if vc == "H" && vi == "H" {
		eq[2] = 0
	} else if vc == "H" || vi == "H" || va == "H" {
		eq[2] = 1
	} else {
		eq[2] = 2
	}

	msi := cvss4Effective(selected, "MSI")
	msa := cvss4Effective(selected, "MSA")
	sc := cvss4Effective(selected, "SC")
	si := cvss4Effective(selected, "SI")
	sa := cvss4Effective(selected, "SA")
	if msi == "S" || msa == "S" {
		eq[3] = 0
	} else if sc == "H" || si == "H" || sa == "H" {
		eq[3] = 1
	} else {
		eq[3] = 2
	}

	switch cvss4Effective(selected, "E") {
	case "A":
		eq[4] = 0
	case "P":
		eq[4] = 1
	default:
		eq[4] = 2
	}

	cr := cvss4Effective(selected, "CR")
	ir := cvss4Effective(selected, "IR")
	ar := cvss4Effective(selected, "AR")
	if (cr == "H" && vc == "H") || (ir == "H" && vi == "H") || (ar == "H" && va == "H") {
		eq[5] = 0
	} else {
		eq[5] = 1
	}

	buf := [6]byte{
		byte('0' + eq[0]), byte('0' + eq[1]), byte('0' + eq[2]),
		byte('0' + eq[3]), byte('0' + eq[4]), byte('0' + eq[5]),
	}
	return eq, string(buf[:])
}

func cvss4Key(eq1, eq2, eq3, eq4, eq5, eq6 int) string {
	buf := [6]byte{
		byte('0' + eq1), byte('0' + eq2), byte('0' + eq3),
		byte('0' + eq4), byte('0' + eq5), byte('0' + eq6),
	}
	return string(buf[:])
}

func scoreCVSSv4(selected map[string]string) float64 {
	noImpact := true
	for _, metric := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		if cvss4Effective(selected, metric) != "N" {
			noImpact = false
			break
		}
	}
	if noImpact {
		return 0.0
	}

	eq, mv := cvss4MacroVector(selected)
	value, ok := cvss4Lookup[mv]
	if !ok {
		return -1
	}

	eq1, eq2, eq3, eq4, eq5, eq6 := eq[0], eq[1], eq[2], eq[3], eq[4], eq[5]

	nextEQ1, hasEQ1 := cvss4Lookup[cvss4Key(eq1+1, eq2, eq3, eq4, eq5, eq6)]
	nextEQ2, hasEQ2 := cvss4Lookup[cvss4Key(eq1, eq2+1, eq3, eq4, eq5, eq6)]

	var nextEQ3EQ6 float64
	var hasEQ3EQ6 bool
	switch {
	case eq3 == 1 && eq6 == 1:
		nextEQ3EQ6, hasEQ3EQ6 = cvss4Lookup[cvss4Key(eq1, eq2, eq3+1, eq4, eq5, eq6)]
	case eq3 == 0 && eq6 == 1:
		nextEQ3EQ6, hasEQ3EQ6 = cvss4Lookup[cvss4Key(eq1, eq2, eq3+1, eq4, eq5, eq6)]
	case eq3 == 1 && eq6 == 0:
		nextEQ3EQ6, hasEQ3EQ6 = cvss4Lookup[cvss4Key(eq1, eq2, eq3, eq4, eq5, eq6+1)]
	case eq3 == 0 && eq6 == 0:
		left, okL := cvss4Lookup[cvss4Key(eq1, eq2, eq3, eq4, eq5, eq6+1)]
		right, okR := cvss4Lookup[cvss4Key(eq1, eq2, eq3+1, eq4, eq5, eq6)]
		if okL && okR {
			hasEQ3EQ6 = true
			if left > right {
				nextEQ3EQ6 = left
			} else {
				nextEQ3EQ6 = right
			}
		} else if okL {
			hasEQ3EQ6 = true
			nextEQ3EQ6 = left
		} else if okR {
			hasEQ3EQ6 = true
			nextEQ3EQ6 = right
		}
	default:
		nextEQ3EQ6, hasEQ3EQ6 = cvss4Lookup[cvss4Key(eq1, eq2, eq3+1, eq4, eq5, eq6+1)]
	}

	nextEQ4, hasEQ4 := cvss4Lookup[cvss4Key(eq1, eq2, eq3, eq4+1, eq5, eq6)]
	_, hasEQ5 := cvss4Lookup[cvss4Key(eq1, eq2, eq3, eq4, eq5+1, eq6)]

	// Find the highest vector in the same MacroVector with all severity distances >= 0.
	var distEQ1, distEQ2, distEQ3EQ6, distEQ4 float64
	foundMax := false
	for _, m1 := range cvss4MaxEQ1[eq1] {
		for _, m2 := range cvss4MaxEQ2[eq2] {
			for _, m36 := range cvss4MaxEQ36[eq3][eq6] {
				for _, m4 := range cvss4MaxEQ4[eq4] {
					for _, m5 := range cvss4MaxEQ5[eq5] {
						maxVec := m1 + m2 + m36 + m4 + m5
						dAV := cvss4AVLevels[cvss4Effective(selected, "AV")] - cvss4AVLevels[cvss4ExtractMetric("AV", maxVec)]
						dPR := cvss4PRLevels[cvss4Effective(selected, "PR")] - cvss4PRLevels[cvss4ExtractMetric("PR", maxVec)]
						dUI := cvss4UILevels[cvss4Effective(selected, "UI")] - cvss4UILevels[cvss4ExtractMetric("UI", maxVec)]
						dAC := cvss4ACLevels[cvss4Effective(selected, "AC")] - cvss4ACLevels[cvss4ExtractMetric("AC", maxVec)]
						dAT := cvss4ATLevels[cvss4Effective(selected, "AT")] - cvss4ATLevels[cvss4ExtractMetric("AT", maxVec)]
						dVC := cvss4VLevels[cvss4Effective(selected, "VC")] - cvss4VLevels[cvss4ExtractMetric("VC", maxVec)]
						dVI := cvss4VLevels[cvss4Effective(selected, "VI")] - cvss4VLevels[cvss4ExtractMetric("VI", maxVec)]
						dVA := cvss4VLevels[cvss4Effective(selected, "VA")] - cvss4VLevels[cvss4ExtractMetric("VA", maxVec)]
						dSC := cvss4SLevels[cvss4Effective(selected, "SC")] - cvss4SLevels[cvss4ExtractMetric("SC", maxVec)]
						dSI := cvss4SLevels[cvss4Effective(selected, "SI")] - cvss4SLevels[cvss4ExtractMetric("SI", maxVec)]
						dSA := cvss4SLevels[cvss4Effective(selected, "SA")] - cvss4SLevels[cvss4ExtractMetric("SA", maxVec)]
						dCR := cvss4RLevels[cvss4Effective(selected, "CR")] - cvss4RLevels[cvss4ExtractMetric("CR", maxVec)]
						dIR := cvss4RLevels[cvss4Effective(selected, "IR")] - cvss4RLevels[cvss4ExtractMetric("IR", maxVec)]
						dAR := cvss4RLevels[cvss4Effective(selected, "AR")] - cvss4RLevels[cvss4ExtractMetric("AR", maxVec)]

						const eps = -1e-9
						if dAV < eps || dPR < eps || dUI < eps ||
							dAC < eps || dAT < eps ||
							dVC < eps || dVI < eps || dVA < eps ||
							dSC < eps || dSI < eps || dSA < eps ||
							dCR < eps || dIR < eps || dAR < eps {
							continue
						}

						distEQ1 = dAV + dPR + dUI
						distEQ2 = dAC + dAT
						distEQ3EQ6 = dVC + dVI + dVA + dCR + dIR + dAR
						distEQ4 = dSC + dSI + dSA
						foundMax = true
						break
					}
					if foundMax {
						break
					}
				}
				if foundMax {
					break
				}
			}
			if foundMax {
				break
			}
		}
		if foundMax {
			break
		}
	}

	const step = 0.1
	var sumNorm float64
	nExisting := 0

	if hasEQ1 {
		nExisting++
		sumNorm += (value - nextEQ1) * (distEQ1 / (cvss4MaxSeverityEQ1[eq1] * step))
	}
	if hasEQ2 {
		nExisting++
		sumNorm += (value - nextEQ2) * (distEQ2 / (cvss4MaxSeverityEQ2[eq2] * step))
	}
	if hasEQ3EQ6 {
		nExisting++
		sumNorm += (value - nextEQ3EQ6) * (distEQ3EQ6 / (cvss4MaxSeverityEQ36[eq3][eq6] * step))
	}
	if hasEQ4 {
		nExisting++
		sumNorm += (value - nextEQ4) * (distEQ4 / (cvss4MaxSeverityEQ4[eq4] * step))
	}
	if hasEQ5 {
		nExisting++
		// eq5 severity distance is always 0.
	}

	if nExisting > 0 {
		value -= sumNorm / float64(nExisting)
	}
	if value < 0 {
		value = 0.0
	}
	if value > 10 {
		value = 10.0
	}
	// Add epsilon before rounding so IEEE-754 half-way representations (e.g.
	// 5.6499999999999995) round up to match FIRST's calculator.
	return math.Round((value+0.000001)*10) / 10
}

func cvss4ExtractMetric(metric, vec string) string {
	prefix := metric + ":"
	idx := strings.Index(vec, prefix)
	if idx < 0 {
		return ""
	}
	rest := vec[idx+len(prefix):]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return rest[:slash]
	}
	return rest
}

var (
	cvss4AVLevels = map[string]float64{"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}
	cvss4PRLevels = map[string]float64{"N": 0.0, "L": 0.1, "H": 0.2}
	cvss4UILevels = map[string]float64{"N": 0.0, "P": 0.1, "A": 0.2}
	cvss4ACLevels = map[string]float64{"L": 0.0, "H": 0.1}
	cvss4ATLevels = map[string]float64{"N": 0.0, "P": 0.1}
	cvss4VLevels  = map[string]float64{"H": 0.0, "L": 0.1, "N": 0.2}
	cvss4SLevels  = map[string]float64{"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}
	cvss4RLevels  = map[string]float64{"H": 0.0, "M": 0.1, "L": 0.2}
)

var cvss4MaxEQ1 = map[int][]string{
	0: {"AV:N/PR:N/UI:N/"},
	1: {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"},
	2: {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"},
}

var cvss4MaxEQ2 = map[int][]string{
	0: {"AC:L/AT:N/"},
	1: {"AC:H/AT:N/", "AC:L/AT:P/"},
}

var cvss4MaxEQ36 = map[int]map[int][]string{
	0: {
		0: {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"},
		1: {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"},
	},
	1: {
		0: {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"},
		1: {
			"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
			"VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
			"VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
			"VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
			"VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
		},
	},
	2: {
		1: {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"},
	},
}

var cvss4MaxEQ4 = map[int][]string{
	0: {"SC:H/SI:S/SA:S/"},
	1: {"SC:H/SI:H/SA:H/"},
	2: {"SC:L/SI:L/SA:L/"},
}

var cvss4MaxEQ5 = map[int][]string{
	0: {"E:A/"},
	1: {"E:P/"},
	2: {"E:U/"},
}

var cvss4MaxSeverityEQ1 = map[int]float64{0: 1, 1: 4, 2: 5}
var cvss4MaxSeverityEQ2 = map[int]float64{0: 1, 1: 2}
var cvss4MaxSeverityEQ36 = map[int]map[int]float64{
	0: {0: 7, 1: 6},
	1: {0: 8, 1: 8},
	2: {1: 10},
}
var cvss4MaxSeverityEQ4 = map[int]float64{0: 6, 1: 5, 2: 4}

var cvss4Lookup = map[string]float64{
	"000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
	"000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
	"000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
	"001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
	"001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
	"001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
	"002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
	"002201": 6.9, "002211": 5.5, "002221": 2.7,
	"010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
	"010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4, "010121": 7.1,
	"010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
	"011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
	"011100": 9.2, "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
	"011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3,
	"012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
	"012201": 6.3, "012211": 2.9, "012221": 1.7,
	"100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
	"100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
	"100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
	"101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
	"101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
	"101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
	"102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
	"102201": 5.3, "102211": 2.1, "102221": 1.3,
	"110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7,
	"110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
	"110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3,
	"111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
	"111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
	"111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
	"112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5,
	"112201": 2.3, "112211": 1.3, "112221": 0.6,
	"200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
	"200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
	"200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
	"201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
	"201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
	"201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
	"202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
	"202201": 2.4, "202211": 0.9, "202221": 0.4,
	"210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5,
	"210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4, "210120": 4.1, "210121": 2,
	"210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2, "210221": 1.1,
	"211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1,
	"211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
	"211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
	"212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
	"212201": 1, "212211": 0.3, "212221": 0.1,
}
