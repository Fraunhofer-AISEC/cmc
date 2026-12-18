// Copyright (c) 2021 Fraunhofer AISEC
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

package tpmdriver

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/google/go-tpm/legacy/tpm2"
)

// Constants for digests and TCG Events
const (
	SHA1_DIGEST_LEN    = 20
	SHA256_DIGEST_LEN  = 32
	SHA384_DIGEST_LEN  = 48
	SHA512_DIGEST_LEN  = 64
	SM3_256_DIGEST_LEN = 32
	MAX_TCG_EVENT_LEN  = 1024
)

// Constants
var (
	// ASCII String Spec ID Event03
	SPEC_ID_SIGNATURE          = [16]byte{0x53, 0x70, 0x65, 0x63, 0x20, 0x49, 0x44, 0x20, 0x45, 0x76, 0x65, 0x6e, 0x74, 0x30, 0x33, 0x00}
	STARTUP_LOCALITY_SIGNATURE = [16]byte{0x53, 0x74, 0x61, 0x72, 0x74, 0x75, 0x70, 0x4C, 0x6F, 0x63, 0x61, 0x6C, 0x69, 0x74, 0x79, 0x00}
	EV_PREBOOT_CERT            = uint32(0)
	EV_POST_CODE               = uint32(1)
	EV_UNUSED                  = uint32(2)
	EV_NO_ACTION               = uint32(3)
	EV_SEPARATOR               = uint32(4)
	EV_ACTION                  = uint32(5)
	EV_EVENT_TAG               = uint32(6)
	EV_S_CRTM_CONTENTS         = uint32(7)
	EV_S_CRTM_VERSION          = uint32(8)
	EV_CPU_MICROCODE           = uint32(9)
	EV_PLATFORM_CONFIG_FLAGS   = uint32(10)
	EV_TABLE_OF_DEVICES        = uint32(11)
	EV_COMPACT_HASH            = uint32(12)
	EV_IPL                     = uint32(13)
	EV_IPL_PARTITION_DATA      = uint32(14)
	EV_NONHOST_CODE            = uint32(15)
	EV_NONHOST_CONFIG          = uint32(16)
	EV_NONHOST_INFO            = uint32(17)
	EV_OMIT_BOOT_DEVICE_EVENTS = uint32(18)
	EV_POST_CODE2              = uint32(19)

	EV_EFI_EVENT_BASE                = uint32(0x80000000)
	EV_EFI_VARIABLE_DRIVER_CONFIG    = uint32(0x80000001)
	EV_EFI_VARIABLE_BOOT             = uint32(0x80000002)
	EV_EFI_BOOT_SERVICES_APPLICATION = uint32(0x80000003)
	EV_EFI_BOOT_SERVICES_DRIVER      = uint32(0x80000004)
	EV_EFI_RUNTIME_SERVICES_DRIVER   = uint32(0x80000005)
	EV_EFI_GPT_EVENT                 = uint32(0x80000006)
	EV_EFI_ACTION                    = uint32(0x80000007)
	EV_EFI_PLATFORM_FIRMWARE_BLOB    = uint32(0x80000008)
	EV_EFI_HANDOFF_TABLES            = uint32(0x80000009)
	EV_EFI_PLATFORM_FIRMWARE_BLOB2   = uint32(0x8000000a)
	EV_EFI_HANDOFF_TABLES2           = uint32(0x8000000b)
	EV_EFI_VARIABLE_BOOT2            = uint32(0x8000000c)
	EV_EFI_GPT_EVENT2                = uint32(0x8000000d)

	EV_EFI_HCRTM_EVENT = uint32(0x80000010)

	EV_EFI_VARIABLE_AUTHORITY    = uint32(0x800000E0)
	EV_EFI_SPDM_FIRMWARE_BLOB    = uint32(0x800000e1)
	EV_EFI_SPDM_FIRMWARE_CONFIG  = uint32(0x800000e2)
	EV_EFI_SPDM_DEVICE_POLICY    = uint32(0x800000e3)
	EV_EFI_SPDM_DEVICE_AUTHORITY = uint32(0x800000e4)
)

// TPM2B_EVENT is a TPM event as specified by the TPM specificatoin
type TPM2B_EVENT struct {
	Size uint16
	Buf  []byte
}

// TCG_EVENT represents the TCG_PCR_EVENT as specified in TCG PC Client Platform Firmware
// Profile Specification
type TCG_EVENT struct {
	PcrIndex      uint32
	EventType     uint32
	Digest        [20]byte
	EventDataSize uint32
}

// TCG_EVENT2 represents the TCG_PCR_EVENT2 as specified in TCG PC Client Platform Firmware
// Profile Specification
type TCG_EVENT2 struct {
	PcrIndex           uint32
	EventType          uint32
	TPML_DIGEST_VALUES []byte
	EventDataSize      uint32
}

// TPML_DIGEST_VALUES are a List of digests extended to PCRIndex
type TPML_DIGEST_VALUES struct {
	Count   uint32
	Digests []TPMT_HA
}

type TPMT_HA struct {
	AlgorithmId uint16
	Digest      []uint8
}

// TCG_EfiSpecIdEvent partially represents the TCG_EfiSpecIdEvent as specified in
// TCG PC Client Platform Firmware Profile Specification
type TCG_EfiSpecIdEvent struct {
	Signature          [16]byte // "Spec ID Event03\x00"
	PlatformClass      uint32
	FamilyVersionMinor uint8
	FamilyVersionMajor uint8
	SpecRevision       uint8
	UintnSize          uint8 // 1 = uint32, 2 = uint64
	NumberOfAlgorithms uint32
}

type TCG_AlgorithmSize struct {
	AlgorithmId uint16 // TPMI_ALG_HASH
	DigestSize  uint16
}

// PCR the firmware measures the ExitBootServices EV_EFI_ACTION events into
const PCR_EXIT_BOOT_SERVICES = 5

// ASCII strings the firmware measures as EV_EFI_ACTION events into PCR 5 while handling
// ExitBootServices, as specified by the TCG PC Client Platform Firmware Profile
var exitBootServicesActions = []string{
	"Exit Boot Services Invocation",
	"Exit Boot Services Returned with Success",
}

// exitBootServicesEvents reconstructs the EV_EFI_ACTION events the firmware measures into PCR 5
// during ExitBootServices. This is only required for TPM2.0 with legay event log format version 1,
// which does not support EFI_TCG2_FINAL_EVENTS_TABLE, which carries events measured after the
// firmware handed out the event log. Those events are therefore extended into the TPM, because in
// this case, they can never appear in the log, making it impossible to replay PCR 5 from the log
// alone. The measured strings are fixed so this does not open up an attack vector.
func exitBootServicesEvents() ([]ar.Component, error) {

	components := make([]ar.Component, 0, len(exitBootServicesActions))
	for _, action := range exitBootServicesActions {
		digest, err := internal.Hash(crypto.SHA1, []byte(action))
		if err != nil {
			return nil, fmt.Errorf("failed to hash EV_EFI_ACTION %q: %w", action, err)
		}
		component := ar.Component{
			Type:        ar.CycloneDxType(ar.TRUST_ANCHOR_TPM, PCR_EXIT_BOOT_SERVICES),
			Name:        eventtypeToString(EV_EFI_ACTION),
			Description: action,
			Hashes: []ar.ReferenceHash{
				{
					Alg:     crypto.SHA1.String(),
					Content: digest,
				},
			},
		}
		component.SetTrustAnchor(ar.TRUST_ANCHOR_TPM)
		component.SetIndex(PCR_EXIT_BOOT_SERVICES)
		components = append(components, component)
	}

	return components, nil
}

func GetBiosArtifacts(file string, addEventData, appendExitBootServices bool, algs []crypto.Hash,
) (map[int]ar.Artifact, error) {

	// Get single events
	components, err := GetBiosMeasurements(file, addEventData, appendExitBootServices, algs)
	if err != nil {
		return nil, fmt.Errorf("failed to get bios measurements: %w", err)
	}

	// Map with PCR index as key
	artifacts := map[int]ar.Artifact{}

	// Convert to artifacts
	for _, component := range components {
		idx, err := component.GetIndex()
		if err != nil {
			return nil, fmt.Errorf("failed to get index: %w", err)
		}

		artifact, ok := artifacts[idx]
		if !ok {
			// No artifact for this index yet, create
			artifact = ar.Artifact{
				Type:  ar.TYPE_PCR_EVENTLOG,
				Index: idx,
			}
		}
		artifact.Events = append(artifact.Events, component)
		artifacts[idx] = artifact
	}

	return artifacts, nil
}

// GetBiosMeasurements retrieves the measurements recorded into the TPM PCRs by BIOS, UEFI and IPL.
// The file with the binary measurements (e.g., /sys/kernel/security/tpm0/binary_bios_measurements)
// must be specified
func GetBiosMeasurements(file string, addEventData, appendExitBootServices bool,
	algs []crypto.Hash,
) ([]ar.Component, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	digests, err := parseBiosMeasurements(data, addEventData, appendExitBootServices, algs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse binary bios measurements event log: %w", err)
	}

	return digests, nil
}

func parseBiosMeasurements(data []byte, addEventData, appendExitBootServices bool,
	algs []crypto.Hash,
) ([]ar.Component, error) {

	tpmAlgs := make([]tpm2.Algorithm, 0, len(algs))
	for _, alg := range algs {
		tpmAlg, err := internal.CryptoToTpm2Hash(alg)
		if err != nil {
			return nil, fmt.Errorf("failed to get hash algorithm: %w", err)
		}
		tpmAlgs = append(tpmAlgs, tpmAlg)
	}

	buf := bytes.NewBuffer(data)

	// Read initial TCG Event to detect event log format
	var event TCG_EVENT
	err := binary.Read(buf, binary.LittleEndian, &event)
	if err != nil {
		return nil, fmt.Errorf("failed to read initial binary data: %w", err)
	}

	// Determine the event log version
	log.Tracef("Initial Event Type: %v", eventtypeToString(event.EventType))

	if event.EventType == EV_NO_ACTION {
		// Eventlog format version 2 or later starts with EV_NO_ACTION event
		specIdBuf := bytes.NewBuffer(buf.Bytes())
		var specIdEvent TCG_EfiSpecIdEvent
		err = binary.Read(specIdBuf, binary.LittleEndian, &specIdEvent)
		if err != nil {
			return nil, fmt.Errorf("failed to parse initial TCG spec ID event: %w", err)
		}

		//skips the data event entries of the EV_NO_ACTION event
		buf.Next(int(event.EventDataSize))

		// Detect the version
		switch specIdEvent.FamilyVersionMajor {
		case 2:
			log.Trace("Detected event log format version 2")
			if appendExitBootServices {
				log.Warn("Ignoring ExitBootServices reconstruction: only applies to event log format version 1")
			}
			return parseBiosMeasurementsV2(buf.Bytes(), addEventData, tpmAlgs)
		default:
			return nil, fmt.Errorf("unsuported Eventlog version %v.%v", specIdEvent.FamilyVersionMajor,
				specIdEvent.FamilyVersionMinor)
		}
	} else {
		// Eventlog format version 1 directly starts with extended events
		log.Trace("Detected event log format version 1")
		return parseBiosMeasurementsV1(data, appendExitBootServices, tpmAlgs)
	}
}

func parseBiosMeasurementsV1(data []byte, appendExitBootServices bool, algs []tpm2.Algorithm,
) ([]ar.Component, error) {

	// The legacy event log format contains SHA-1 digests only
	for _, alg := range algs {
		if alg != tpm2.AlgSHA1 {
			hashAlg, err := internal.Tpm2ToCryptoHash(alg)
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf(
				"event log format version 1 does not contain %v digests, only SHA-1",
				hashAlg.String())
		}
	}

	buf := bytes.NewBuffer(data)
	extends := make([]ar.Component, 0)

	// An entry is at least 32 Bytes long
	for buf.Len() >= 32 {

		var event TCG_EVENT
		err := binary.Read(buf, binary.LittleEndian, &event)
		if err != nil {
			return nil, fmt.Errorf("failed to read initial binary data: %w", err)
		}

		// Skip the event data
		buf.Next(int(event.EventDataSize))

		//add to extends
		component := ar.Component{
			Type: ar.CycloneDxType(ar.TRUST_ANCHOR_TPM, int(event.PcrIndex)),
			Name: eventtypeToString(event.EventType),
			Hashes: []ar.ReferenceHash{
				{
					Alg:     crypto.SHA1.String(),
					Content: event.Digest[:],
				},
			},
		}
		component.SetTrustAnchor(ar.TRUST_ANCHOR_TPM)
		component.SetIndex(int(event.PcrIndex))
		extends = append(extends, component)
	}

	// Must be appended last, as the firmware measures them after all other logged events
	if appendExitBootServices {
		events, err := exitBootServicesEvents()
		if err != nil {
			return nil, err
		}
		log.Debugf("Reconstructing %v ExitBootServices EV_EFI_ACTION events for PCR%v",
			len(events), PCR_EXIT_BOOT_SERVICES)
		extends = append(extends, events...)
	}

	return extends, nil

}

func parseBiosMeasurementsV2(data []byte, addEventData bool, algs []tpm2.Algorithm) ([]ar.Component, error) {

	buf := bytes.NewBuffer(data)
	extends := make([]ar.Component, 0)
	initializedPCR := make([]bool, 24) //bool array track of what pcrs have been initialized

	// An entry is at least 16 Bytes long
	for buf.Len() >= 16 {

		// Reading the first PCR entry
		var pcrIndex, eventType, digestCount uint32
		// var pcrIndex int
		binary.Read(buf, binary.LittleEndian, &pcrIndex)
		binary.Read(buf, binary.LittleEndian, &eventType)
		eventName := eventtypeToString(eventType)
		binary.Read(buf, binary.LittleEndian, &digestCount)

		// Collect the digests of all PCR banks the event was extended into. Digests of
		// hash algorithms not supported by the CMC are filtered out later on
		digests := make(map[tpm2.Algorithm]ar.HexByte, digestCount)
		for i := 0; i < int(digestCount); i++ {
			var digestAlgorithmID uint16
			binary.Read(buf, binary.LittleEndian, &digestAlgorithmID)
			digestLength, err := algorithmIDtoSize(digestAlgorithmID)
			if err != nil {
				return nil, err
			}
			if int(digestLength)+4 > buf.Len() {
				return nil, errors.New("not enough remaining bytes in buffer")
			}
			digest := make(ar.HexByte, digestLength)
			binary.Read(buf, binary.LittleEndian, &digest)
			digests[tpm2.Algorithm(digestAlgorithmID)] = digest
		}

		var eventSize uint32
		binary.Read(buf, binary.LittleEndian, &eventSize)
		if int(eventSize) > buf.Len() {
			return nil, errors.New("not enough remaining bytes in buffer")
		}

		//data to include in the Components
		var extendedeventData *ar.EventData

		//bytes of the event should be added to the array
		eventData := make([]uint8, eventSize)
		binary.Read(buf, binary.LittleEndian, &eventData)

		parseEvent := true

		//checks for locality
		if int(pcrIndex) >= len(initializedPCR) {
			return nil, fmt.Errorf("invalid PCR index %v", pcrIndex)
		}
		//pcr value has not been initialized
		if !initializedPCR[pcrIndex] {
			//generate the locality entry
			entry, skipEvent, err := generateLocalityEntry(int(pcrIndex), eventType, eventData,
				algs, digests)
			if err != nil {
				log.Warnf("Failed to generate locality entry for PCR%v: %v", pcrIndex, err)
			} else {
				extends = append(extends, entry)
			}
			parseEvent = !skipEvent
			initializedPCR[pcrIndex] = true

		}
		if parseEvent {
			extendedeventData = ar.ParseEventData(eventData, eventName)
		}

		//skip event
		if eventName == eventtypeToString(EV_NO_ACTION) {
			continue
		}

		extend := ar.Component{
			Type: ar.CycloneDxType(ar.TRUST_ANCHOR_TPM, int(pcrIndex)),
			Name: eventName,
		}
		extend.SetTrustAnchor(ar.TRUST_ANCHOR_TPM)
		extend.SetIndex(int(pcrIndex))

		hashes, err := refHashes(digests, algs)
		if err != nil {
			return nil, fmt.Errorf("failed to get digests for PCR%v event %v: %w",
				pcrIndex, eventName, err)
		}
		extend.Hashes = hashes

		if extendedeventData != nil {
			extend.Description = extendedeventData.StringContent
			if addEventData {
				extend.EventData = extendedeventData
			}
		}

		extends = append(extends, extend)
	}

	return extends, nil
}

// availableAlgs returns the hash algorithms of the digests of an event log entry which are
// supported by the CMC in a deterministic order
func availableAlgs(digests map[tpm2.Algorithm]ar.HexByte) []tpm2.Algorithm {
	algs := make([]tpm2.Algorithm, 0, len(digests))
	for alg := range digests {
		if _, err := internal.Tpm2ToCryptoHash(alg); err != nil {
			// Digests of unsupported hash algorithms are implicitly skipped
			continue
		}
		algs = append(algs, alg)
	}
	slices.Sort(algs)
	return algs
}

// refHashes converts the digests of an event log entry into reference hashes for the specified
// hash algorithms. If no algorithms are specified, the digests of all supported PCR banks
// present in the event log entry are returned
func refHashes(digests map[tpm2.Algorithm]ar.HexByte, algs []tpm2.Algorithm,
) ([]ar.ReferenceHash, error) {

	if len(algs) == 0 {
		algs = availableAlgs(digests)
	}

	hashes := make([]ar.ReferenceHash, 0, len(algs))
	for _, alg := range algs {
		hashAlg, err := internal.Tpm2ToCryptoHash(alg)
		if err != nil {
			return nil, err
		}
		digest, ok := digests[alg]
		if !ok {
			return nil, fmt.Errorf("event log does not contain %v digest", hashAlg.String())
		}
		hashes = append(hashes, ar.ReferenceHash{
			Alg:     hashAlg.String(),
			Content: digest,
		})
	}

	return hashes, nil
}

func generateLocalityEntry(pcrIndex int, eventType uint32, eventData []uint8, algs []tpm2.Algorithm,
	digests map[tpm2.Algorithm]ar.HexByte) (ar.Component, bool, error) {
	var found_hcrtm bool
	var locality byte
	skipEvent := false
	eventD := bytes.NewBuffer(eventData)

	if pcrIndex == 0 {
		if eventType == EV_EFI_HCRTM_EVENT {
			found_hcrtm = true
			locality = 0x04 //startup locality shall be set to 0x04 if a H-CRTM event was found
		}

		/* Handle StartupLocality in replay for PCR0 */
		if !found_hcrtm && eventType == EV_NO_ACTION && pcrIndex == 0 {
			if eventD.Len() < 17 { // sizeof(EV_NO_ACTION_STRUCT))
				return ar.Component{}, false, errors.New("eventsize is too small")
			}

			signature := eventD.Next(16)

			if bytes.Equal(signature, STARTUP_LOCALITY_SIGNATURE[:]) {

				locality = eventD.Next(1)[0]
				skipEvent = true
			}
		}
	}

	entry := ar.Component{
		Type: ar.CycloneDxType(ar.TRUST_ANCHOR_TPM, pcrIndex),
		Name: ar.NAME_PCR_INIT_VALUE,
	}
	entry.SetTrustAnchor(ar.TRUST_ANCHOR_TPM)
	entry.SetIndex(pcrIndex)

	// If no algs are specified, add all available PCR banks
	initAlgs := algs
	if len(initAlgs) == 0 {
		initAlgs = availableAlgs(digests)
	}

	// The PCR init value is a zero-filled digest of the size of the respective hash algorithm
	// with the startup locality in the last byte
	for _, alg := range initAlgs {
		hashAlg, err := internal.Tpm2ToCryptoHash(alg)
		if err != nil {
			return ar.Component{}, skipEvent, err
		}
		digest := make([]byte, hashAlg.Size())
		digest[hashAlg.Size()-1] = locality
		entry.Hashes = append(entry.Hashes, ar.ReferenceHash{
			Alg:     hashAlg.String(),
			Content: digest,
		})
	}

	if len(entry.Hashes) == 0 {
		return ar.Component{}, skipEvent, fmt.Errorf(
			"PCR%v event log entry does not contain any supported digest", pcrIndex)
	}

	//generate the Locality
	return entry, skipEvent, nil
}

// switch for the event types
func eventtypeToString(event_type uint32) string {
	switch event_type {
	case EV_PREBOOT_CERT:
		return "EV_PREBOOT_CERT"
	case EV_POST_CODE:
		return "EV_POST_CODE"
	case EV_UNUSED:
		return "EV_UNUSED"
	case EV_NO_ACTION:
		return "EV_NO_ACTION"
	case EV_SEPARATOR:
		return "EV_SEPARATOR"
	case EV_ACTION:
		return "EV_ACTION"
	case EV_EVENT_TAG:
		return "EV_EVENT_TAG"
	case EV_S_CRTM_CONTENTS:
		return "EV_S_CRTM_CONTENTS"
	case EV_S_CRTM_VERSION:
		return "EV_S_CRTM_VERSION"
	case EV_CPU_MICROCODE:
		return "EV_CPU_MICROCODE"
	case EV_PLATFORM_CONFIG_FLAGS:
		return "EV_PLATFORM_CONFIG_FLAGS"
	case EV_TABLE_OF_DEVICES:
		return "EV_TABLE_OF_DEVICES"
	case EV_COMPACT_HASH:
		return "EV_COMPACT_HASH"
	case EV_IPL:
		return "EV_IPL"
	case EV_IPL_PARTITION_DATA:
		return "EV_IPL_PARTITION_DATA"
	case EV_NONHOST_CODE:
		return "EV_NONHOST_CODE"
	case EV_NONHOST_CONFIG:
		return "EV_NONHOST_CONFIG"
	case EV_NONHOST_INFO:
		return "EV_NONHOST_INFO"
	case EV_OMIT_BOOT_DEVICE_EVENTS:
		return "EV_OMIT_BOOT_DEVICE_EVENTS"
	case EV_POST_CODE2:
		return "EV_POST_CODE2"
	case EV_EFI_EVENT_BASE:
		return "EV_EFI_HCRTM_EVENT"
	case EV_EFI_VARIABLE_DRIVER_CONFIG:
		return "EV_EFI_VARIABLE_DRIVER_CONFIG"
	case EV_EFI_VARIABLE_BOOT:
		return "EV_EFI_VARIABLE_BOOT"
	case EV_EFI_BOOT_SERVICES_APPLICATION:
		return "EV_EFI_BOOT_SERVICES_APPLICATION"
	case EV_EFI_BOOT_SERVICES_DRIVER:
		return "EV_EFI_BOOT_SERVICES_DRIVER"
	case EV_EFI_RUNTIME_SERVICES_DRIVER:
		return "EV_EFI_RUNTIME_SERVICES_DRIVER"
	case EV_EFI_GPT_EVENT:
		return "EV_EFI_GPT_EVENT"
	case EV_EFI_ACTION:
		return "EV_EFI_ACTION"
	case EV_EFI_PLATFORM_FIRMWARE_BLOB:
		return "EV_EFI_PLATFORM_FIRMWARE_BLOB"
	case EV_EFI_HANDOFF_TABLES:
		return "EV_EFI_HANDOFF_TABLES"
	case EV_EFI_PLATFORM_FIRMWARE_BLOB2:
		return "EV_EFI_PLATFORM_FIRMWARE_BLOB2"
	case EV_EFI_HANDOFF_TABLES2:
		return "EV_EFI_HANDOFF_TABLES2"
	case EV_EFI_VARIABLE_BOOT2:
		return "EV_EFI_VARIABLE_BOOT2"
	case EV_EFI_GPT_EVENT2:
		return "EV_EFI_GPT_EVENT2"
	case EV_EFI_HCRTM_EVENT:
		return "EV_EFI_HCRTM_EVENT"
	case EV_EFI_VARIABLE_AUTHORITY:
		return "EV_EFI_VARIABLE_AUTHORITY"
	case EV_EFI_SPDM_FIRMWARE_BLOB:
		return "EV_EFI_SPDM_FIRMWARE_BLOB"
	case EV_EFI_SPDM_FIRMWARE_CONFIG:
		return "EV_EFI_SPDM_FIRMWARE_CONFIG"
	case EV_EFI_SPDM_DEVICE_POLICY:
		return "EV_EFI_SPDM_DEVICE_POLICY"
	case EV_EFI_SPDM_DEVICE_AUTHORITY:
		return "EV_EFI_SPDM_DEVICE_AUTHORITY"
	default:
		return "Unknown event type"
	}
}

func algorithmIDtoSize(algorithmID uint16) (uint16, error) {
	switch algorithmID {
	case 0x0004:
		return SHA1_DIGEST_LEN, nil
	case 0x000b:
		return SHA256_DIGEST_LEN, nil
	case 0x000c:
		return SHA384_DIGEST_LEN, nil
	case 0x000d:
		return SHA512_DIGEST_LEN, nil
	case 0x0012:
		return SM3_256_DIGEST_LEN, nil
	}
	return 0, fmt.Errorf("unknown Hash Algorithm")
}
