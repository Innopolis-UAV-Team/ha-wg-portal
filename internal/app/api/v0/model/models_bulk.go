package model

type BulkPeerRequest struct {
	Identifiers []string `json:"Identifiers" binding:"required"`
	Reason      string   `json:"Reason"`
}

type BulkPeerTransferRequest struct {
	Identifiers    []string `json:"Identifiers" binding:"required"`
	UserIdentifier string   `json:"UserIdentifier" binding:"required"`
}

type BulkUserRequest struct {
	Identifiers []string `json:"Identifiers" binding:"required"`
}
