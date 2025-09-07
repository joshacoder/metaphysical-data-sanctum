;; metaphysical-data-sanctum

;; Administrative privilege tier classifications
(define-constant PRIVILEGE_TIER_OBSERVER "read")
(define-constant PRIVILEGE_TIER_MODIFIER "write") 
(define-constant PRIVILEGE_TIER_CONTROLLER "admin")

;; System error code definitions
(define-constant ERR_ACCESS_FORBIDDEN (err u100))
(define-constant ERR_INVALID_DATA_FORMAT (err u101))
(define-constant ERR_REPOSITORY_NOT_FOUND (err u102))
(define-constant ERR_REPOSITORY_EXISTS (err u103))
(define-constant ERR_METADATA_VALIDATION_FAILED (err u104))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u105))
(define-constant ERR_TIME_BOUNDARY_EXCEEDED (err u106))
(define-constant ERR_PRIVILEGE_LEVEL_INVALID (err u107))
(define-constant ERR_CATEGORY_LABEL_INVALID (err u108))

;; System administrator constant
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; Global repository counter management
(define-data-var repository-sequence-counter uint u0)

;; Data validation helper functions
(define-private (verify-title-format (title-string (string-ascii 50)))
    (and
        (> (len title-string) u0)
        (<= (len title-string) u50)
    )
)

(define-private (verify-hash-signature (hash-string (string-ascii 64)))
    (and
        (is-eq (len hash-string) u64)
        (> (len hash-string) u0)
    )
)

(define-private (verify-description-length (description-text (string-ascii 200)))
    (and
        (>= (len description-text) u1)
        (<= (len description-text) u200)
    )
)

(define-private (verify-category-name (category-string (string-ascii 20)))
    (and
        (>= (len category-string) u1)
        (<= (len category-string) u20)
    )
)

(define-private (verify-privilege-designation (privilege-string (string-ascii 10)))
    (or
        (is-eq privilege-string PRIVILEGE_TIER_OBSERVER)
        (is-eq privilege-string PRIVILEGE_TIER_MODIFIER)
        (is-eq privilege-string PRIVILEGE_TIER_CONTROLLER)
    )
)

(define-private (verify-time-duration (duration-blocks uint))
    (and
        (> duration-blocks u0)
        (<= duration-blocks u52560)
    )
)

(define-private (verify-external-user (user-principal principal))
    (not (is-eq user-principal tx-sender))
)

(define-private (verify-tag-list (tag-collection (list 5 (string-ascii 30))))
    (and
        (>= (len tag-collection) u1)
        (<= (len tag-collection) u5)
        (is-eq (len (filter verify-individual-tag tag-collection)) (len tag-collection))
    )
)

(define-private (verify-individual-tag (tag-item (string-ascii 30)))
    (and
        (> (len tag-item) u0)
        (<= (len tag-item) u30)
    )
)

(define-private (verify-modification-flag (can-modify bool))
    (or (is-eq can-modify true) (is-eq can-modify false))
)

;; Core data structure for repository storage
(define-map digital-repositories
    { repository-id: uint }
    {
        title-identifier: (string-ascii 50),
        owner-address: principal,
        content-hash: (string-ascii 64),
        description-text: (string-ascii 200),
        creation-timestamp: uint,
        last-update-timestamp: uint,
        category-label: (string-ascii 20),
        metadata-tags: (list 5 (string-ascii 30))
    }
)

;; Access control mapping for user permissions
(define-map user-access-permissions
    { repository-id: uint, authorized-user: principal }
    {
        permission-level: (string-ascii 10),
        grant-timestamp: uint,
        expiration-timestamp: uint,
        can-modify-content: bool
    }
)

;; Alternative storage matrix for specialized queries
(define-map indexed-digital-repositories
    { repository-id: uint }
    {
        title-identifier: (string-ascii 50),
        owner-address: principal,
        content-hash: (string-ascii 64),
        description-text: (string-ascii 200),
        creation-timestamp: uint,
        last-update-timestamp: uint,
        category-label: (string-ascii 20),
        metadata-tags: (list 5 (string-ascii 30))
    }
)

;; Repository existence verification
(define-private (check-repository-exists (repository-id uint))
    (is-some (map-get? digital-repositories { repository-id: repository-id }))
)

;; Owner authorization verification
(define-private (verify-repository-owner (repository-id uint) (user-address principal))
    (match (map-get? digital-repositories { repository-id: repository-id })
        repository-data (is-eq (get owner-address repository-data) user-address)
        false
    )
)

;; Primary repository creation function
(define-public (create-new-repository 
    (title-identifier (string-ascii 50))
    (content-hash (string-ascii 64))
    (description-text (string-ascii 200))
    (category-label (string-ascii 20))
    (metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (next-repository-id (+ (var-get repository-sequence-counter) u1))
            (current-block-height block-height)
        )
        ;; Input validation sequence
        (asserts! (verify-title-format title-identifier) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-hash-signature content-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length description-text) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-category-name category-label) ERR_CATEGORY_LABEL_INVALID)
        (asserts! (verify-tag-list metadata-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Store repository in primary data structure
        (map-set digital-repositories
            { repository-id: next-repository-id }
            {
                title-identifier: title-identifier,
                owner-address: tx-sender,
                content-hash: content-hash,
                description-text: description-text,
                creation-timestamp: current-block-height,
                last-update-timestamp: current-block-height,
                category-label: category-label,
                metadata-tags: metadata-tags
            }
        )

        ;; Update global counter state
        (var-set repository-sequence-counter next-repository-id)
        (ok next-repository-id)
    )
)

;; Repository modification function with ownership validation
(define-public (modify-existing-repository
    (repository-id uint)
    (new-title-identifier (string-ascii 50))
    (new-content-hash (string-ascii 64))
    (new-description-text (string-ascii 200))
    (new-metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-repository (unwrap! (map-get? digital-repositories { repository-id: repository-id }) ERR_REPOSITORY_NOT_FOUND))
        )
        ;; Authorization validation
        (asserts! (verify-repository-owner repository-id tx-sender) ERR_ACCESS_FORBIDDEN)

        ;; Data format validation
        (asserts! (verify-title-format new-title-identifier) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-hash-signature new-content-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length new-description-text) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-tag-list new-metadata-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Apply modifications with timestamp update
        (map-set digital-repositories
            { repository-id: repository-id }
            (merge existing-repository {
                title-identifier: new-title-identifier,
                content-hash: new-content-hash,
                description-text: new-description-text,
                last-update-timestamp: block-height,
                metadata-tags: new-metadata-tags
            })
        )
        (ok true)
    )
)

;; User access permission granting function
(define-public (grant-user-access
    (repository-id uint)
    (authorized-user principal)
    (permission-level (string-ascii 10))
    (duration-blocks uint)
    (can-modify-content bool)
)
    (let
        (
            (current-block-height block-height)
            (expiration-block (+ current-block-height duration-blocks))
        )
        ;; Permission and existence validation
        (asserts! (check-repository-exists repository-id) ERR_REPOSITORY_NOT_FOUND)
        (asserts! (verify-repository-owner repository-id tx-sender) ERR_ACCESS_FORBIDDEN)
        (asserts! (verify-external-user authorized-user) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-privilege-designation permission-level) ERR_PRIVILEGE_LEVEL_INVALID)
        (asserts! (verify-time-duration duration-blocks) ERR_TIME_BOUNDARY_EXCEEDED)
        (asserts! (verify-modification-flag can-modify-content) ERR_INVALID_DATA_FORMAT)

        ;; Create access permission record
        (map-set user-access-permissions
            { repository-id: repository-id, authorized-user: authorized-user }
            {
                permission-level: permission-level,
                grant-timestamp: current-block-height,
                expiration-timestamp: expiration-block,
                can-modify-content: can-modify-content
            }
        )
        (ok true)
    )
)

;; Optimized repository update function with streamlined validation
(define-public (fast-repository-update
    (repository-id uint)
    (new-title-identifier (string-ascii 50))
    (new-content-hash (string-ascii 64))
    (new-description-text (string-ascii 200))
    (new-metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-repository (unwrap! (map-get? digital-repositories { repository-id: repository-id }) ERR_REPOSITORY_NOT_FOUND))
        )
        ;; Owner verification
        (asserts! (verify-repository-owner repository-id tx-sender) ERR_ACCESS_FORBIDDEN)

        ;; Create updated repository structure
        (let
            (
                (updated-repository (merge existing-repository {
                    title-identifier: new-title-identifier,
                    content-hash: new-content-hash,
                    description-text: new-description-text,
                    metadata-tags: new-metadata-tags
                }))
            )
            ;; Apply update operation
            (map-set digital-repositories { repository-id: repository-id } updated-repository)
            (ok true)
        )
    )
)

;; Enhanced repository creation with dual storage matrices
(define-public (create-indexed-repository
    (title-identifier (string-ascii 50))
    (content-hash (string-ascii 64))
    (description-text (string-ascii 200))
    (category-label (string-ascii 20))
    (metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (next-repository-id (+ (var-get repository-sequence-counter) u1))
            (current-block-height block-height)
            (repository-owner tx-sender)
        )
        ;; Complete input validation process
        (asserts! (verify-title-format title-identifier) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-hash-signature content-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length description-text) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-category-name category-label) ERR_CATEGORY_LABEL_INVALID)
        (asserts! (verify-tag-list metadata-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Store in indexed repository matrix for optimized queries
        (map-set indexed-digital-repositories
            { repository-id: next-repository-id }
            {
                title-identifier: title-identifier,
                owner-address: repository-owner,
                content-hash: content-hash,
                description-text: description-text,
                creation-timestamp: current-block-height,
                last-update-timestamp: current-block-height,
                category-label: category-label,
                metadata-tags: metadata-tags
            }
        )

        ;; Increment sequence counter and return new ID
        (var-set repository-sequence-counter next-repository-id)
        (ok next-repository-id)
    )
)

;; Advanced repository modification with enhanced security validation
(define-public (secure-repository-reconfiguration
    (repository-id uint)
    (new-title-identifier (string-ascii 50))
    (new-content-hash (string-ascii 64))
    (new-description-text (string-ascii 200))
    (new-metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-repository (unwrap! (map-get? digital-repositories { repository-id: repository-id }) ERR_REPOSITORY_NOT_FOUND))
            (current-owner (get owner-address existing-repository))
        )
        ;; Multi-layer authorization verification
        (asserts! (is-eq current-owner tx-sender) ERR_ACCESS_FORBIDDEN)
        (asserts! (verify-repository-owner repository-id tx-sender) ERR_ACCESS_FORBIDDEN)

        ;; Comprehensive data validation
        (asserts! (verify-title-format new-title-identifier) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-hash-signature new-content-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length new-description-text) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-tag-list new-metadata-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Execute modification with timestamp tracking
        (map-set digital-repositories
            { repository-id: repository-id }
            (merge existing-repository {
                title-identifier: new-title-identifier,
                content-hash: new-content-hash,
                description-text: new-description-text,
                last-update-timestamp: block-height,
                metadata-tags: new-metadata-tags
            })
        )
        (ok true)
    )
)

;; Enhanced user permission management with extended validation
(define-public (establish-user-privileges
    (repository-id uint)
    (authorized-user principal)
    (permission-level (string-ascii 10))
    (duration-blocks uint)
    (can-modify-content bool)
)
    (let
        (
            (current-block-height block-height)
            (expiration-block (+ current-block-height duration-blocks))
            (repository-exists (check-repository-exists repository-id))
        )
        ;; Comprehensive validation sequence
        (asserts! repository-exists ERR_REPOSITORY_NOT_FOUND)
        (asserts! (verify-repository-owner repository-id tx-sender) ERR_ACCESS_FORBIDDEN)
        (asserts! (verify-external-user authorized-user) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-privilege-designation permission-level) ERR_PRIVILEGE_LEVEL_INVALID)
        (asserts! (verify-time-duration duration-blocks) ERR_TIME_BOUNDARY_EXCEEDED)
        (asserts! (verify-modification-flag can-modify-content) ERR_INVALID_DATA_FORMAT)

        ;; Establish user access privileges
        (map-set user-access-permissions
            { repository-id: repository-id, authorized-user: authorized-user }
            {
                permission-level: permission-level,
                grant-timestamp: current-block-height,
                expiration-timestamp: expiration-block,
                can-modify-content: can-modify-content
            }
        )
        (ok true)
    )
)

