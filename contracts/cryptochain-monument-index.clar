;; Cryptochain-Monument-Index

;; Contract deployment authority principal
(define-constant PROTOCOL_ADMIN tx-sender)

;; Globala sequence tracking for record generation
(define-data-var record-sequence uint u0)

;; System response codes for transaction outcomes
(define-constant ERR_RECORD_MISSING (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_INVALID_LABEL (err u303))
(define-constant ERR_WEIGHT_BOUNDS (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_REGION_INVALID (err u306))
(define-constant ERR_ACTION_BLOCKED (err u307))
(define-constant ERR_NO_PERMISSION (err u308))
(define-constant ERR_AUTH_FAILURE (err u309))
(define-constant ERR_PRINCIPAL_BAD (err u310))
(define-constant ERR_DUPLICATE_WATCH (err u311))
(define-constant ERR_NO_WATCH (err u312))

;; Primary storage map for celestial records
(define-map celestial-records
  { record-id: uint }
  {
    label-text: (string-ascii 64),
    custodian-addr: principal,
    mass-value: uint,
    creation-height: uint,
    region-code: (string-ascii 32),
    description-text: (string-ascii 128),
    classification-list: (list 10 (string-ascii 32))
  }
)


;; Custodian watch list for tracking interest
(define-map custodian-watchlist
  { watcher-addr: principal, watched-record: uint }
  {
    watch-initiated: uint,
    watch-updated: uint
  }
)

;; Permission matrix for access control
(define-map permission-matrix
  { record-id: uint, requesting-addr: principal }
  { 
    permission-flag: bool,
    grantor-addr: principal,
    grant-height: uint
  }
)

;; Internal helper to check record existence
(define-private (does-record-exist (record-num uint))
  (is-some (map-get? celestial-records { record-id: record-num }))
)

;; Internal helper to verify custodian ownership
(define-private (is-record-custodian (record-num uint) (check-addr principal))
  (match (map-get? celestial-records { record-id: record-num })
    found-record (is-eq (get custodian-addr found-record) check-addr)
    false
  )
)

;; Internal helper to validate principal address format
(define-private (is-valid-principal (addr-to-check principal))
  (not (is-eq addr-to-check 'ST000000000000000000002AMW42H))
)

;; Internal helper to check permission status
(define-private (has-view-permission (record-num uint) (check-addr principal))
  (match (map-get? permission-matrix { record-id: record-num, requesting-addr: check-addr })
    found-permission (get permission-flag found-permission)
    false
  )
)

;; Internal helper to check watchlist status
(define-private (is-on-watchlist (record-num uint) (check-addr principal))
  (is-some (map-get? custodian-watchlist { watcher-addr: check-addr, watched-record: record-num }))
)

;; Validation function for individual classification tags
(define-private (is-tag-valid (tag-string (string-ascii 32)))
  (and 
    (> (len tag-string) u0)
    (< (len tag-string) u33)
  )
)

;; Validation function for classification tag lists
(define-private (are-tags-valid (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter is-tag-valid tag-array)) (len tag-array))
  )
)

;; Public function for multi-step authentication verification
(define-public (verify-authentication-token (record-num uint) (token-value uint) (action-label (string-ascii 32)))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
      (found-permission (unwrap! (map-get? permission-matrix { record-id: record-num, requesting-addr: tx-sender }) ERR_NO_PERMISSION))
      (hash-result (+ record-num block-height (get mass-value found-record)))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (has-view-permission record-num tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len action-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len action-label) u33) ERR_INVALID_LABEL)
    (asserts! (> token-value u0) ERR_AUTH_FAILURE)
    (asserts! (is-eq (mod hash-result u1000) (mod token-value u1000)) ERR_AUTH_FAILURE)

    (map-set permission-matrix
      { record-id: record-num, requesting-addr: tx-sender }
      (merge found-permission { grant-height: block-height })
    )
    (ok hash-result)
  )
)

;; Public function to validate record data integrity
(define-public (validate-record-integrity (record-num uint))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
      (custodian-permission (map-get? permission-matrix { record-id: record-num, requesting-addr: (get custodian-addr found-record) }))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (is-record-custodian record-num tx-sender) ERR_UNAUTHORIZED)
    (asserts! (is-some custodian-permission) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get label-text found-record)) u0) (< (len (get label-text found-record)) u65)) ERR_INVALID_LABEL)
    (asserts! (and (> (get mass-value found-record) u0) (< (get mass-value found-record) u1000000000)) ERR_WEIGHT_BOUNDS)
    (asserts! (and (> (len (get region-code found-record)) u0) (< (len (get region-code found-record)) u33)) ERR_REGION_INVALID)
    (asserts! (and (> (len (get description-text found-record)) u0) (< (len (get description-text found-record)) u129)) ERR_INVALID_LABEL)
    (asserts! (are-tags-valid (get classification-list found-record)) ERR_INVALID_LABEL)
    (ok true)
  )
)

;; Public function for emergency custodian reassignment by admin
(define-public (emergency-reassign-custodian (record-num uint) (new-custodian principal) (reason-text (string-ascii 64)))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (is-valid-principal new-custodian) ERR_PRINCIPAL_BAD)
    (asserts! (> (len reason-text) u0) ERR_INVALID_LABEL)
    (asserts! (< (len reason-text) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq new-custodian (get custodian-addr found-record))) ERR_AUTH_FAILURE)

    (map-set celestial-records
      { record-id: record-num }
      (merge found-record { custodian-addr: new-custodian })
    )
    (map-set permission-matrix
      { record-id: record-num, requesting-addr: new-custodian }
      {
        permission-flag: true,
        grantor-addr: PROTOCOL_ADMIN,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to create audit trail entries
(define-public (create-audit-entry (record-num uint) (event-type (string-ascii 32)) (event-info (string-ascii 96)))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (has-view-permission record-num tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len event-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len event-type) u33) ERR_INVALID_LABEL)
    (asserts! (> (len event-info) u0) ERR_INVALID_LABEL)
    (asserts! (< (len event-info) u97) ERR_INVALID_LABEL)

    (map-set permission-matrix
      { record-id: record-num, requesting-addr: tx-sender }
      { 
        permission-flag: true,
        grantor-addr: tx-sender,
        grant-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Public function to register new celestial record
(define-public (register-new-record (label-input (string-ascii 64)) (mass-input uint) (region-input (string-ascii 32)) 
                                    (description-input (string-ascii 128)) (tags-input (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len label-input) u0) ERR_INVALID_LABEL)
    (asserts! (< (len label-input) u65) ERR_INVALID_LABEL)
    (asserts! (> mass-input u0) ERR_WEIGHT_BOUNDS)
    (asserts! (< mass-input u1000000000) ERR_WEIGHT_BOUNDS)
    (asserts! (> (len region-input) u0) ERR_REGION_INVALID)
    (asserts! (< (len region-input) u33) ERR_REGION_INVALID)
    (asserts! (> (len description-input) u0) ERR_INVALID_LABEL)
    (asserts! (< (len description-input) u129) ERR_INVALID_LABEL)
    (asserts! (are-tags-valid tags-input) ERR_INVALID_LABEL)

    (map-insert celestial-records
      { record-id: next-id }
      {
        label-text: label-input,
        custodian-addr: tx-sender,
        mass-value: mass-input,
        creation-height: block-height,
        region-code: region-input,
        description-text: description-input,
        classification-list: tags-input
      }
    )
    (map-insert permission-matrix
      { record-id: next-id, requesting-addr: tx-sender }
      { 
        permission-flag: true,
        grantor-addr: tx-sender,
        grant-height: block-height
      }
    )
    (var-set record-sequence next-id)
    (ok next-id)
  )
)

;; Public function to add record to personal watchlist
(define-public (add-to-watchlist (record-num uint))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (has-view-permission record-num tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (is-on-watchlist record-num tx-sender)) ERR_DUPLICATE_WATCH)

    (map-insert custodian-watchlist
      { watcher-addr: tx-sender, watched-record: record-num }
      {
        watch-initiated: block-height,
        watch-updated: block-height
      }
    )
    (ok true)
  )
)

;; Public function to grant viewing permission
(define-public (grant-view-permission (record-num uint) (recipient-addr principal))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (is-record-custodian record-num tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient-addr tx-sender)) ERR_AUTH_FAILURE)

    (map-set permission-matrix
      { record-id: record-num, requesting-addr: recipient-addr }
      { 
        permission-flag: true,
        grantor-addr: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke viewing permission
(define-public (revoke-view-permission (record-num uint) (recipient-addr principal))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
      (found-permission (unwrap! (map-get? permission-matrix { record-id: record-num, requesting-addr: recipient-addr }) ERR_UNAUTHORIZED))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (is-record-custodian record-num tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient-addr tx-sender)) ERR_AUTH_FAILURE)

    (map-delete permission-matrix { record-id: record-num, requesting-addr: recipient-addr })
    (if (is-on-watchlist record-num recipient-addr)
      (map-delete custodian-watchlist { watcher-addr: recipient-addr, watched-record: record-num })
      true
    )
    (ok true)
  )
)

;; Read-only function to check permission status
(define-read-only (get-permission-status (record-num uint) (check-addr principal))
  (ok (has-view-permission record-num check-addr))
)

;; Public function to update record data fields
(define-public (update-record-fields (record-num uint) (new-label (string-ascii 64)) (new-mass uint) 
                                     (new-region (string-ascii 32)) (new-description (string-ascii 128)) 
                                     (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (is-eq (get custodian-addr found-record) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-label) u65) ERR_INVALID_LABEL)
    (asserts! (> new-mass u0) ERR_WEIGHT_BOUNDS)
    (asserts! (< new-mass u1000000000) ERR_WEIGHT_BOUNDS)
    (asserts! (> (len new-region) u0) ERR_REGION_INVALID)
    (asserts! (< (len new-region) u33) ERR_REGION_INVALID)
    (asserts! (> (len new-description) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-description) u129) ERR_INVALID_LABEL)
    (asserts! (are-tags-valid new-tags) ERR_INVALID_LABEL)

    (map-set celestial-records
      { record-id: record-num }
      (merge found-record { 
        label-text: new-label, 
        mass-value: new-mass, 
        region-code: new-region, 
        description-text: new-description, 
        classification-list: new-tags 
      })
    )
    (ok true)
  )
)

;; Public function to transfer custodian ownership
(define-public (transfer-custodianship (record-num uint) (new-custodian principal))
  (let
    (
      (found-record (unwrap! (map-get? celestial-records { record-id: record-num }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist record-num) ERR_RECORD_MISSING)
    (asserts! (is-record-custodian record-num tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_AUTH_FAILURE)
    (asserts! (is-valid-principal new-custodian) ERR_PRINCIPAL_BAD)

    (map-set celestial-records
      { record-id: record-num }
      (merge found-record { custodian-addr: new-custodian })
    )
    (map-set permission-matrix
      { record-id: record-num, requesting-addr: new-custodian }
      {
        permission-flag: true,
        grantor-addr: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

