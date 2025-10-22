;; keystone-data

;; System response codes for transaction states
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_INPUT (err u303))
(define-constant ERR_INVALID_AMOUNT (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_INVALID_OWNER (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Contract deployer address
(define-constant contract-owner tx-sender)

;; Sequential identifier for record management
(define-data-var record-counter uint u0)

;; Primary storage for record data
(define-map record-ledger
  { record-id: uint }
  {
    identifier-text: (string-ascii 64),
    owner-address: principal,
    quantity-value: uint,
    creation-block: uint,
    metadata-text: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map access-control-list
  { record-id: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Record integrity validation storage
(define-map integrity-tracker
  { record-id: uint }
  {
    computed-hash: uint,
    validation-block: uint,
    is-valid: bool,
    validator-address: principal
  }
)

;; Transfer history ledger
(define-map transfer-history
  { transfer-id: uint }
  {
    origin-record: uint,
    destination-record: uint,
    initiator-address: principal,
    transfer-state: (string-ascii 16),
    timestamp-block: uint,
    hash-value: uint
  }
)

;; Transfer counter variable
(define-data-var transfer-id-counter uint u0)

;; Multi-party approval tracking
(define-map approval-operations
  { operation-id: uint }
  {
    target-record: uint,
    action-type: (string-ascii 32),
    signatures-needed: uint,
    approvers-list: (list 5 principal),
    creator-principal: principal,
    expiration-block: uint
  }
)

;; Operation counter for approvals
(define-data-var operation-id-counter uint u0)

;; Security freeze tracking
(define-map freeze-status-map
  { record-id: uint }
  {
    is-frozen: bool,
    frozen-by: principal,
    frozen-at-block: uint,
    freeze-note: (string-ascii 64)
  }
)

;; Activity logging storage
(define-map activity-log
  { record-id: uint, log-timestamp: uint }
  {
    actor-principal: principal,
    action-description: (string-ascii 32),
    success-flag: bool,
    log-block: uint
  }
)

;; Validate individual tag string
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Validate complete tag collection
(define-private (are-tags-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

;; Check if record exists in storage
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? record-ledger { record-id: record-id }))
)

;; Validate record identifier and quantity
(define-private (validate-input-data (id-text (string-ascii 64)) (qty uint) (meta (string-ascii 128)))
  (and
    (> (len id-text) u0)
    (< (len id-text) u65)
    (> qty u0)
    (< qty u1000000000)
    (> (len meta) u0)
    (< (len meta) u129)
  )
)

;; Verify record sequence bounds
(define-private (check-record-bounds (record-id uint))
  (and 
    (does-record-exist record-id)
    (> record-id u0)
    (<= record-id (var-get record-counter))
  )
)

;; Create new record with validation
(define-public (create-new-record 
  (identifier-text (string-ascii 64))
  (quantity-value uint)
  (metadata-text (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len identifier-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len identifier-text) u65) ERR_INVALID_INPUT)
    (asserts! (> quantity-value u0) ERR_INVALID_AMOUNT)
    (asserts! (< quantity-value u1000000000) ERR_INVALID_AMOUNT)
    (asserts! (> (len metadata-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len metadata-text) u129) ERR_INVALID_INPUT)
    (asserts! (are-tags-valid tag-list) ERR_INVALID_TAG)

    (map-insert record-ledger
      { record-id: new-record-id }
      {
        identifier-text: identifier-text,
        owner-address: tx-sender,
        quantity-value: quantity-value,
        creation-block: block-height,
        metadata-text: metadata-text,
        tag-list: tag-list
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Transfer ownership of record
(define-public (change-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_UNAUTHORIZED)

    (map-set record-ledger
      { record-id: record-id }
      (merge record-info { owner-address: new-owner })
    )
    (ok true)
  )
)

;; Update consent status
(define-public (update-consent-flag (record-id uint) (consent-status bool))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_UNAUTHORIZED)
    (ok consent-status)
  )
)

;; Grant access to principal
(define-public (add-authorized-principal (record-id uint) (principal-to-add principal))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_UNAUTHORIZED)
    (ok true)
  )
)

;; Remove access from principal
(define-public (remove-authorized-principal (record-id uint) (principal-to-remove principal))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_UNAUTHORIZED)
    (ok true)
  )
)

;; Execute secure record transfer
(define-public (execute-record-migration 
  (source-id uint) 
  (new-owner principal)
  (keep-permissions bool))
  (let
    (
      (source-data (unwrap! (map-get? record-ledger { record-id: source-id }) ERR_RECORD_NOT_FOUND))
      (next-record (+ (var-get record-counter) u1))
      (next-transfer (+ (var-get transfer-id-counter) u1))
      (hash-computation (+ 
        (* source-id u1000)
        (* next-record u100)
        (mod block-height u1000)
      ))
    )
    (asserts! (does-record-exist source-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address source-data) tx-sender) ERR_UNAUTHORIZED)

    (if keep-permissions
      (map-insert access-control-list
        { record-id: next-record, authorized-principal: tx-sender }
        { has-access: true }
      )
      true
    )

    (map-insert transfer-history
      { transfer-id: next-transfer }
      {
        origin-record: source-id,
        destination-record: next-record,
        initiator-address: tx-sender,
        transfer-state: "completed",
        timestamp-block: block-height,
        hash-value: hash-computation
      }
    )

    (var-set record-counter next-record)
    (var-set transfer-id-counter next-transfer)

    (ok next-record)
  )
)

;; Verify transfer integrity
(define-public (check-transfer-validity (transfer-id uint))
  (let
    (
      (transfer-info (unwrap! (map-get? transfer-history { transfer-id: transfer-id }) ERR_RECORD_NOT_FOUND))
      (source-data (map-get? record-ledger { record-id: (get origin-record transfer-info) }))
      (dest-data (unwrap! (map-get? record-ledger { record-id: (get destination-record transfer-info) }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (or
      (is-eq (get initiator-address transfer-info) tx-sender)
      (is-eq (get owner-address dest-data) tx-sender)
      (match source-data
        src (is-eq (get owner-address src) tx-sender)
        false
      )
    ) ERR_UNAUTHORIZED)

    (ok {
      is-valid: (is-eq (get transfer-state transfer-info) "completed"),
      source-exists: (is-some source-data),
      destination-exists: true,
      hash-value: (get hash-value transfer-info)
    })
  )
)

;; Compute and validate data integrity
(define-public (compute-integrity-hash (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (id-length (len (get identifier-text record-info)))
      (meta-length (len (get metadata-text record-info)))
      (qty-value (get quantity-value record-info))
      (tags-count (len (get tag-list record-info)))
      (hash-result (+ 
        (* id-length u100)
        (* meta-length u10)
        (mod qty-value u1000)
        (* tags-count u50)
        (mod block-height u100)
      ))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or
      (is-eq (get owner-address record-info) tx-sender)
      (is-some (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))
      (is-eq contract-owner tx-sender)
    ) ERR_UNAUTHORIZED)

    (asserts! (validate-input-data 
      (get identifier-text record-info)
      (get quantity-value record-info)
      (get metadata-text record-info)
    ) ERR_INVALID_INPUT)

    (asserts! (are-tags-valid (get tag-list record-info)) ERR_INVALID_TAG)

    (map-set integrity-tracker
      { record-id: record-id }
      {
        computed-hash: hash-result,
        validation-block: block-height,
        is-valid: true,
        validator-address: tx-sender
      }
    )
    (ok hash-result)
  )
)

;; Check integrity status
(define-public (get-integrity-status (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (integrity-info (map-get? integrity-tracker { record-id: record-id }))
    )
    (asserts! (or
      (is-eq (get owner-address record-info) tx-sender)
      (is-some (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))
    ) ERR_UNAUTHORIZED)

    (match integrity-info
      info (ok (get is-valid info))
      (ok false)
    )
  )
)

;; Initialize multi-signature operation
(define-public (start-multisig-operation 
  (record-id uint) 
  (action-type (string-ascii 32)) 
  (required-sigs uint)
  (expiry-duration uint))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (next-op-id (+ (var-get operation-id-counter) u1))
      (expiry-time (+ block-height expiry-duration))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> required-sigs u0) ERR_INVALID_AMOUNT)
    (asserts! (<= required-sigs u5) ERR_INVALID_AMOUNT)
    (asserts! (> expiry-duration u0) ERR_INVALID_AMOUNT)
    (asserts! (< expiry-duration u1000) ERR_INVALID_AMOUNT)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len action-type) u33) ERR_INVALID_INPUT)

    (map-insert approval-operations
      { operation-id: next-op-id }
      {
        target-record: record-id,
        action-type: action-type,
        signatures-needed: required-sigs,
        approvers-list: (list tx-sender),
        creator-principal: tx-sender,
        expiration-block: expiry-time
      }
    )

    (var-set operation-id-counter next-op-id)
    (ok next-op-id)
  )
)

;; Add signature to operation
(define-public (sign-operation (operation-id uint))
  (let
    (
      (op-info (unwrap! (map-get? approval-operations { operation-id: operation-id }) ERR_RECORD_NOT_FOUND))
      (record-info (unwrap! (map-get? record-ledger { record-id: (get target-record op-info) }) ERR_RECORD_NOT_FOUND))
      (signers (get approvers-list op-info))
    )
    (asserts! (< block-height (get expiration-block op-info)) ERR_UNAUTHORIZED)
    (asserts! (is-none (index-of signers tx-sender)) ERR_DUPLICATE_RECORD)

    (asserts! (or
      (is-eq (get owner-address record-info) tx-sender)
      (is-some (map-get? access-control-list { record-id: (get target-record op-info), authorized-principal: tx-sender }))
    ) ERR_UNAUTHORIZED)

    (ok true)
  )
)

;; Apply freeze to record
(define-public (freeze-record-access 
  (record-id uint) 
  (reason-text (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-freeze (map-get? freeze-status-map { record-id: record-id }))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address record-info) tx-sender)
      (is-eq contract-owner tx-sender)
    ) ERR_UNAUTHORIZED)

    (asserts! (> (len reason-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len reason-text) u65) ERR_INVALID_INPUT)

    (asserts! (is-none current-freeze) ERR_DUPLICATE_RECORD)

    (map-insert freeze-status-map
      { record-id: record-id }
      {
        is-frozen: true,
        frozen-by: tx-sender,
        frozen-at-block: block-height,
        freeze-note: reason-text
      }
    )
    (ok true)
  )
)

;; Remove freeze from record
(define-public (unfreeze-record-access (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (freeze-info (unwrap! (map-get? freeze-status-map { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (or 
      (is-eq (get owner-address record-info) tx-sender)
      (is-eq contract-owner tx-sender)
      (is-eq (get frozen-by freeze-info) tx-sender)
    ) ERR_UNAUTHORIZED)

    (ok true)
  )
)

;; Log access activity
(define-public (record-activity-log 
  (record-id uint) 
  (action-type (string-ascii 32)) 
  (was-successful bool))
  (let
    (
      (timestamp-value (+ (* block-height u1000) (mod block-height u1000)))
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len action-type) u33) ERR_INVALID_INPUT)

    (asserts! (or 
      (is-eq (get owner-address record-info) tx-sender)
      (is-some (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))
    ) ERR_UNAUTHORIZED)
    (ok timestamp-value)
  )
)

;; Bulk permission management
(define-public (batch-update-permissions 
  (record-id uint) 
  (principals-list (list 5 principal)) 
  (grant-access bool))
  (let
    (
      (record-info (unwrap! (map-get? record-ledger { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-info) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len principals-list) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len principals-list) u5) ERR_INVALID_INPUT)

    (fold process-permission principals-list { rec-id: record-id, grant: grant-access, ok: true })
    (ok true)
  )
)

;; Permission processing helper
(define-private (process-permission 
  (principal-addr principal) 
  (ctx { rec-id: uint, grant: bool, ok: bool }))
  (if (get ok ctx)
    (begin
      (if (get grant ctx)
        (map-set access-control-list
          { record-id: (get rec-id ctx), authorized-principal: principal-addr }
          { has-access: true }
        )
        (map-delete access-control-list
          { record-id: (get rec-id ctx), authorized-principal: principal-addr }
        )
      )
      ctx
    )
    ctx
  )
)

;; Verify system operational status
(define-public (check-system-status)
  (ok {
    counter-active: (> (var-get record-counter) u0),
    owner-match: (is-eq contract-owner tx-sender),
    version-number: u1
  })
)


