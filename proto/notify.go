package proto

// NotifyPayload is the standardized alert payload accepted by notifyd POST /api/v1/notify.
type NotifyPayload struct {
	Source    string `json:"source"`
	Severity  string `json:"severity"` // info / warn / critical
	DedupKey  string `json:"dedup_key"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Status    string `json:"status"` // firing / resolved
	Timestamp int64  `json:"timestamp"`
}
