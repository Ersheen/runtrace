package cloudtrail

import (
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
)

const maxDecompressedBytes = 128 << 20

// Event represents the subset of CloudTrail fields needed for RunTrace correlation and capture checks.
type Event struct {
	EventID           string `json:"eventID"`
	EventTime         string `json:"eventTime,omitempty"`
	EventSource       string `json:"eventSource"`
	EventName         string `json:"eventName"`
	ErrorCode         string `json:"errorCode"`
	UserAgent         string `json:"userAgent"`
	ReadOnly          *bool  `json:"readOnly"`
	RequestParameters struct {
		RoleArn         string `json:"roleArn,omitempty"`
		RoleSessionName string `json:"roleSessionName,omitempty"`
		Name            string `json:"name,omitempty"`
		BucketName      string `json:"bucketName,omitempty"`
	} `json:"requestParameters"`
	UserIdentity struct {
		Type               string         `json:"type,omitempty"`
		AccountID          string         `json:"accountId,omitempty"`
		PrincipalID        string         `json:"principalId,omitempty"`
		AccessKeyID        string         `json:"accessKeyId"`
		TransactionContext map[string]any `json:"transactionContext"`
		SessionContext     struct {
			SessionIssuer struct {
				Type string `json:"type,omitempty"`
				Arn  string `json:"arn,omitempty"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
	ResponseElements struct {
		Credentials struct {
			AccessKeyID string `json:"accessKeyId"`
			Expiration  string `json:"expiration,omitempty"`
		} `json:"credentials"`
	} `json:"responseElements"`
}

// TransactionPair extracts non-empty string runId and runAttempt fields from userIdentity.transactionContext.
func TransactionPair(e Event) (string, string, bool) {
	c := e.UserIdentity.TransactionContext
	id, _ := c["runId"].(string)
	a, _ := c["runAttempt"].(string)
	return id, a, id != "" && a != ""
}

// Decode parses CloudTrail Records arrays or AWS CLI lookup-events Events arrays (optionally gzipped).
func Decode(data []byte) ([]Event, error) {
	if len(data) > maxDecompressedBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", maxDecompressedBytes)
	}
	if bytes.HasPrefix(data, []byte{31, 139}) {
		z, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		data, err = io.ReadAll(io.LimitReader(z, maxDecompressedBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxDecompressedBytes {
			return nil, fmt.Errorf("gzipped input exceeds %d bytes", maxDecompressedBytes)
		}
	}
	var doc struct {
		Records []Event `json:"Records"`
		Events  []struct {
			CloudTrailEvent string `json:"CloudTrailEvent"`
		} `json:"Events"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid CloudTrail JSON: %w", err)
	}
	for i, x := range doc.Events {
		var e Event
		if err := json.Unmarshal([]byte(x.CloudTrailEvent), &e); err != nil {
			return nil, fmt.Errorf("invalid lookup event %d", i)
		}
		doc.Records = append(doc.Records, e)
	}
	if len(doc.Records) == 0 {
		return nil, fmt.Errorf("expected nonempty Records or Events")
	}
	return doc.Records, nil
}

// ReadFile bounds allocation for both plain JSON and compressed exports.
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDecompressedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDecompressedBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", maxDecompressedBytes)
	}
	return b, nil
}
