;; vanguard-tracking-infrastructure

;; Access control matrix for record visibility
(define-map access-control-matrix
  { record-id: uint, viewer-principal: principal }
  { 
    access-granted: bool,
    authorized-by: principal,
    grant-block-height: uint
  }
)

;; Monitoring registry for owner-record relationships
(define-map monitoring-registry
  { owner-principal: principal, record-id: uint }
  {
    initial-monitor-block: uint,
    last-update-block: uint
  }
)

;; Transaction result indicators
(define-constant ERROR_ENTRY_NOT_FOUND (err u301))
(define-constant ERROR_ENTRY_ALREADY_EXISTS (err u302))
(define-constant ERROR_INVALID_IDENTIFIER (err u303))
(define-constant ERROR_INVALID_QUANTITY (err u304))
(define-constant ERROR_UNAUTHORIZED_OWNER (err u305))
(define-constant ERROR_MALFORMED_REGION (err u306))
(define-constant ERROR_RESTRICTED_ACTION (err u307))
(define-constant ERROR_ACCESS_DENIED (err u308))
(define-constant ERROR_INVALID_VERIFICATION_CODE (err u309))
(define-constant ERROR_MALFORMED_PRINCIPAL (err u310))
(define-constant ERROR_ALREADY_MONITORED (err u311))
(define-constant ERROR_NOT_MONITORED (err u312))

;; Global counter for total registered records
(define-data-var total-record-count uint u0)

;; Contract deployer principal
(define-constant PROTOCOL_ADMINISTRATOR tx-sender)

;; Core record repository with composite data structures
(define-map record-repository
  { record-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-principal: principal,
    quantity-value: uint,
    creation-block: uint,
    region-code: (string-ascii 32),
    auxiliary-data: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Modify existing record attributes
(define-public (modify-record-attributes (record-id uint) (identifier (string-ascii 64)) (quantity uint) 
                                    (region (string-ascii 32)) (auxiliary (string-ascii 128)) 
                                    (categories (list 10 (string-ascii 32))))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-principal repository-data) tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (> (len identifier) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len identifier) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (> quantity u0) ERROR_INVALID_QUANTITY)
    (asserts! (< quantity u1000000000) ERROR_INVALID_QUANTITY)
    (asserts! (> (len region) u0) ERROR_MALFORMED_REGION)
    (asserts! (< (len region) u33) ERROR_MALFORMED_REGION)
    (asserts! (> (len auxiliary) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len auxiliary) u129) ERROR_INVALID_IDENTIFIER)
    (asserts! (is-valid-category-collection categories) ERROR_INVALID_IDENTIFIER)

    (map-set record-repository
      { record-id: record-id }
      (merge repository-data { 
        identifier-string: identifier, 
        quantity-value: quantity, 
        region-code: region, 
        auxiliary-data: auxiliary, 
        category-tags: categories 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to different principal
(define-public (reassign-record-ownership (record-id uint) (target-owner principal))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-authorized-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (not (is-eq target-owner tx-sender)) ERROR_INVALID_VERIFICATION_CODE)
    (asserts! (is-principal-valid target-owner) ERROR_MALFORMED_PRINCIPAL)

    (map-set record-repository
      { record-id: record-id }
      (merge repository-data { owner-principal: target-owner })
    )

    (map-set access-control-matrix
      { record-id: record-id, viewer-principal: target-owner }
      {
        access-granted: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Grant viewing privileges to specific principal
(define-public (authorize-viewer-access (record-id uint) (target-viewer principal))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-authorized-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (not (is-eq target-viewer tx-sender)) ERROR_INVALID_VERIFICATION_CODE)

    (map-set access-control-matrix
      { record-id: record-id, viewer-principal: target-viewer }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Remove viewing privileges from specific principal
(define-public (revoke-viewer-access (record-id uint) (target-viewer principal))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-matrix { record-id: record-id, viewer-principal: target-viewer }) ERROR_UNAUTHORIZED_OWNER))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-authorized-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (not (is-eq target-viewer tx-sender)) ERROR_INVALID_VERIFICATION_CODE)

    (map-delete access-control-matrix { record-id: record-id, viewer-principal: target-viewer })
    (if (is-actively-monitored record-id target-viewer)
      (map-delete monitoring-registry { owner-principal: target-viewer, record-id: record-id })
      true
    )
    (ok true)
  )
)

;; Register record for monitoring by current principal
(define-public (register-monitoring-interest (record-id uint))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (has-viewer-access record-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-actively-monitored record-id tx-sender)) ERROR_ALREADY_MONITORED)

    (map-insert monitoring-registry
      { owner-principal: tx-sender, record-id: record-id }
      {
        initial-monitor-block: block-height,
        last-update-block: block-height
      }
    )
    (ok true)
  )
)

;; Administrative ownership override with justification
(define-public (administrative-ownership-override (record-id uint) (target-owner principal) (justification (string-ascii 64)))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMINISTRATOR) ERROR_UNAUTHORIZED_OWNER)
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-principal-valid target-owner) ERROR_MALFORMED_PRINCIPAL)
    (asserts! (> (len justification) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len justification) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (not (is-eq target-owner (get owner-principal repository-data))) ERROR_INVALID_VERIFICATION_CODE)

    (map-set record-repository
      { record-id: record-id }
      (merge repository-data { owner-principal: target-owner })
    )

    (map-set access-control-matrix
      { record-id: record-id, viewer-principal: target-owner }
      {
        access-granted: true,
        authorized-by: PROTOCOL_ADMINISTRATOR,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Comprehensive record integrity validation
(define-public (perform-integrity-validation (record-id uint))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
      (owner-access-check (map-get? access-control-matrix { record-id: record-id, viewer-principal: (get owner-principal repository-data) }))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-authorized-owner record-id tx-sender) ERROR_UNAUTHORIZED_OWNER)

    (asserts! (is-some owner-access-check) ERROR_ACCESS_DENIED)
    (asserts! (and (> (len (get identifier-string repository-data)) u0) (< (len (get identifier-string repository-data)) u65)) ERROR_INVALID_IDENTIFIER)
    (asserts! (and (> (get quantity-value repository-data) u0) (< (get quantity-value repository-data) u1000000000)) ERROR_INVALID_QUANTITY)
    (asserts! (and (> (len (get region-code repository-data)) u0) (< (len (get region-code repository-data)) u33)) ERROR_MALFORMED_REGION)
    (asserts! (and (> (len (get auxiliary-data repository-data)) u0) (< (len (get auxiliary-data repository-data)) u129)) ERROR_INVALID_IDENTIFIER)
    (asserts! (is-valid-category-collection (get category-tags repository-data)) ERROR_INVALID_IDENTIFIER)

    (ok true)
  )
)

;; Execute verification protocol with token authentication
(define-public (execute-verification-protocol (record-id uint) (verification-token uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-matrix { record-id: record-id, viewer-principal: tx-sender }) ERROR_ACCESS_DENIED))
      (computed-hash (+ record-id block-height (get quantity-value repository-data)))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (has-viewer-access record-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len operation-descriptor) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-descriptor) u33) ERROR_INVALID_IDENTIFIER)
    (asserts! (> verification-token u0) ERROR_INVALID_VERIFICATION_CODE)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-token u1000)) ERROR_INVALID_VERIFICATION_CODE)

    (map-set access-control-matrix
      { record-id: record-id, viewer-principal: tx-sender }
      (merge access-data { grant-block-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Generate audit trail entry for record operations
(define-public (generate-audit-entry (record-id uint) (operation-category (string-ascii 32)) (operation-description (string-ascii 96)))
  (let
    (
      (repository-data (unwrap! (map-get? record-repository { record-id: record-id }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_ENTRY_NOT_FOUND)
    (asserts! (has-viewer-access record-id tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len operation-category) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-category) u33) ERROR_INVALID_IDENTIFIER)
    (asserts! (> (len operation-description) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-description) u97) ERROR_INVALID_IDENTIFIER)

    (map-set access-control-matrix
      { record-id: record-id, viewer-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )

    (ok block-height)
  )
)


;; Verify if category tag meets structural requirements
(define-private (is-valid-category-tag (category-tag (string-ascii 32)))
  (and 
    (> (len category-tag) u0)
    (< (len category-tag) u33)
  )
)

;; Validate entire category tag collection
(define-private (is-valid-category-collection (category-collection (list 10 (string-ascii 32))))
  (and
    (> (len category-collection) u0)
    (<= (len category-collection) u10)
    (is-eq (len (filter is-valid-category-tag category-collection)) (len category-collection))
  )
)

;; Confirm record existence in repository
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? record-repository { record-id: record-id }))
)

;; Check principal format validity
(define-private (is-principal-valid (target-principal principal))
  (not (is-eq target-principal 'ST000000000000000000002AMW42H))
)

;; Confirm ownership rights for specified record
(define-private (is-authorized-owner (record-id uint) (target-principal principal))
  (match (map-get? record-repository { record-id: record-id })
    repository-data (is-eq (get owner-principal repository-data) target-principal)
    false
  )
)

;; Verify viewer access permissions
(define-private (has-viewer-access (record-id uint) (target-principal principal))
  (match (map-get? access-control-matrix { record-id: record-id, viewer-principal: target-principal })
    access-data (get access-granted access-data)
    false
  )
)

;; Check if record is actively monitored by principal
(define-private (is-actively-monitored (record-id uint) (target-principal principal))
  (is-some (map-get? monitoring-registry { owner-principal: target-principal, record-id: record-id }))
)

;; Create new record entry with comprehensive validation
(define-public (create-record-entry (identifier (string-ascii 64)) (quantity uint) (region (string-ascii 32)) 
                                    (auxiliary (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get total-record-count) u1))
    )
    (asserts! (> (len identifier) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len identifier) u65) ERROR_INVALID_IDENTIFIER)
    (asserts! (> quantity u0) ERROR_INVALID_QUANTITY)
    (asserts! (< quantity u1000000000) ERROR_INVALID_QUANTITY)
    (asserts! (> (len region) u0) ERROR_MALFORMED_REGION)
    (asserts! (< (len region) u33) ERROR_MALFORMED_REGION)
    (asserts! (> (len auxiliary) u0) ERROR_INVALID_IDENTIFIER)
    (asserts! (< (len auxiliary) u129) ERROR_INVALID_IDENTIFIER)
    (asserts! (is-valid-category-collection categories) ERROR_INVALID_IDENTIFIER)

    (map-insert record-repository
      { record-id: next-record-id }
      {
        identifier-string: identifier,
        owner-principal: tx-sender,
        quantity-value: quantity,
        creation-block: block-height,
        region-code: region,
        auxiliary-data: auxiliary,
        category-tags: categories
      }
    )

    (map-insert access-control-matrix
      { record-id: next-record-id, viewer-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (var-set total-record-count next-record-id)
    (ok next-record-id)
  )
)


