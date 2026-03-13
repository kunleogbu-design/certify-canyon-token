;; CertifyCanyon - Zero-Knowledge Identity Verification Platform

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u101))
(define-constant ERR-INVALID-PROOF (err u102))
(define-constant ERR-ALREADY-EXISTS (err u103))
(define-constant ERR-INVALID-VERIFIER (err u104))
(define-constant ERR-INSUFFICIENT-STAKE (err u105))
(define-constant ERR-REPUTATION-TOO-LOW (err u106))

;; Minimum stake required to become a verifier (in microSTX)
(define-constant MIN-VERIFIER-STAKE u1000000)

;; Reward for successful verification (in reputation points)
(define-constant VERIFICATION-REWARD u10)

;; Data Variables
(define-data-var credential-nonce uint u0)
(define-data-var proof-nonce uint u0)
(define-data-var total-verifications uint u0)

;; Data Maps

;; Credential Vault - stores encrypted credential metadata
(define-map credential-vaults
    { credential-id: uint }
    {
        owner: principal,
        credential-hash: (buff 32),
        attribute-type: (string-ascii 50),
        issuer: principal,
        issued-at: uint,
        expires-at: uint,
        is-active: bool
    }
)

;; User credentials mapping
(define-map user-credentials
    { user: principal, index: uint }
    { credential-id: uint }
)

(define-map user-credential-count
    { user: principal }
    { count: uint }
)

;; ZK Proof records
(define-map zk-proofs
    { proof-id: uint }
    {
        credential-id: uint,
        prover: principal,
        proof-hash: (buff 32),
        attribute-claim: (string-ascii 100),
        verified: bool,
        verified-by: (optional principal),
        verified-at: (optional uint),
        created-at: uint
    }
)

;; Verifier registry
(define-map verifiers
    { verifier: principal }
    {
        stake-amount: uint,
        reputation-score: uint,
        total-verifications: uint,
        successful-verifications: uint,
        registered-at: uint,
        is-active: bool
    }
)

;; Reputation tokens
(define-map reputation-balances
    { user: principal }
    { balance: uint }
)

;; Verification history
(define-map verification-history
    { proof-id: uint, verifier: principal }
    {
        timestamp: uint,
        result: bool
    }
)

;; Read-only functions

;; Get credential details
(define-read-only (get-credential (credential-id uint))
    (map-get? credential-vaults { credential-id: credential-id })
)

;; Get user credential count
(define-read-only (get-user-credential-count (user principal))
    (default-to 
        { count: u0 }
        (map-get? user-credential-count { user: user })
    )
)

;; Get user credential by index
(define-read-only (get-user-credential-by-index (user principal) (index uint))
    (map-get? user-credentials { user: user, index: index })
)

;; Get proof details
(define-read-only (get-proof (proof-id uint))
    (map-get? zk-proofs { proof-id: proof-id })
)

;; Get verifier details
(define-read-only (get-verifier (verifier principal))
    (map-get? verifiers { verifier: verifier })
)

;; Get reputation balance
(define-read-only (get-reputation-balance (user principal))
    (default-to 
        { balance: u0 }
        (map-get? reputation-balances { user: user })
    )
)

;; Check if user is authorized verifier
(define-read-only (is-authorized-verifier (verifier principal))
    (match (map-get? verifiers { verifier: verifier })
        verifier-data (and (get is-active verifier-data) 
                          (>= (get stake-amount verifier-data) MIN-VERIFIER-STAKE))
        false
    )
)

;; Get total platform statistics
(define-read-only (get-platform-stats)
    {
        total-credentials: (var-get credential-nonce),
        total-proofs: (var-get proof-nonce),
        total-verifications: (var-get total-verifications)
    }
)

;; Public functions

;; Register as a verifier
(define-public (register-verifier)
    (let
        (
            (caller tx-sender)
        )
        ;; Check if already registered
        (asserts! (is-none (map-get? verifiers { verifier: caller })) ERR-ALREADY-EXISTS)
        
        ;; Register verifier
        (map-set verifiers
            { verifier: caller }
            {
                stake-amount: u0,
                reputation-score: u0,
                total-verifications: u0,
                successful-verifications: u0,
                registered-at: block-height,
                is-active: true
            }
        )
        
        (ok true)
    )
)

;; Stake STX to become active verifier
(define-public (stake-as-verifier (amount uint))
    (let
        (
            (caller tx-sender)
            (verifier-data (unwrap! (map-get? verifiers { verifier: caller }) ERR-NOT-AUTHORIZED))
        )
        ;; Check minimum stake
        (asserts! (>= amount MIN-VERIFIER-STAKE) ERR-INSUFFICIENT-STAKE)
        
        ;; Transfer STX to contract (in production, this would use stx-transfer?)
        ;; For now, we just update the stake amount
        (map-set verifiers
            { verifier: caller }
            (merge verifier-data { 
                stake-amount: (+ (get stake-amount verifier-data) amount),
                is-active: true
            })
        )
        
        (ok true)
    )
)

;; Create credential vault
(define-public (create-credential (credential-hash (buff 32)) 
                                  (attribute-type (string-ascii 50))
                                  (issuer principal)
                                  (expires-at uint))
    (let
        (
            (caller tx-sender)
            (new-credential-id (+ (var-get credential-nonce) u1))
            (user-count (get count (get-user-credential-count caller)))
        )
        ;; Create credential
        (map-set credential-vaults
            { credential-id: new-credential-id }
            {
                owner: caller,
                credential-hash: credential-hash,
                attribute-type: attribute-type,
                issuer: issuer,
                issued-at: block-height,
                expires-at: expires-at,
                is-active: true
            }
        )
        
        ;; Add to user's credential list
        (map-set user-credentials
            { user: caller, index: user-count }
            { credential-id: new-credential-id }
        )
        
        ;; Update user credential count
        (map-set user-credential-count
            { user: caller }
            { count: (+ user-count u1) }
        )
        
        ;; Increment nonce
        (var-set credential-nonce new-credential-id)
        
        (ok new-credential-id)
    )
)

;; Generate ZK proof
(define-public (generate-proof (credential-id uint)
                               (proof-hash (buff 32))
                               (attribute-claim (string-ascii 100)))
    (let
        (
            (caller tx-sender)
            (credential (unwrap! (map-get? credential-vaults { credential-id: credential-id }) ERR-CREDENTIAL-NOT-FOUND))
            (new-proof-id (+ (var-get proof-nonce) u1))
        )
        ;; Verify ownership
        (asserts! (is-eq (get owner credential) caller) ERR-NOT-AUTHORIZED)
        
        ;; Verify credential is active and not expired
        (asserts! (get is-active credential) ERR-INVALID-PROOF)
        (asserts! (< block-height (get expires-at credential)) ERR-INVALID-PROOF)
        
        ;; Create proof record
        (map-set zk-proofs
            { proof-id: new-proof-id }
            {
                credential-id: credential-id,
                prover: caller,
                proof-hash: proof-hash,
                attribute-claim: attribute-claim,
                verified: false,
                verified-by: none,
                verified-at: none,
                created-at: block-height
            }
        )
        
        ;; Increment nonce
        (var-set proof-nonce new-proof-id)
        
        (ok new-proof-id)
    )
)

;; Verify a ZK proof
(define-public (verify-proof (proof-id uint) (is-valid bool))
    (let
        (
            (caller tx-sender)
            (proof (unwrap! (map-get? zk-proofs { proof-id: proof-id }) ERR-INVALID-PROOF))
            (verifier-data (unwrap! (map-get? verifiers { verifier: caller }) ERR-INVALID-VERIFIER))
        )
        ;; Check if caller is authorized verifier
        (asserts! (is-authorized-verifier caller) ERR-INVALID-VERIFIER)
        
        ;; Check if proof hasn't been verified yet
        (asserts! (not (get verified proof)) ERR-ALREADY-EXISTS)
        
        ;; Update proof
        (map-set zk-proofs
            { proof-id: proof-id }
            (merge proof {
                verified: true,
                verified-by: (some caller),
                verified-at: (some block-height)
            })
        )
        
        ;; Record verification history
        (map-set verification-history
            { proof-id: proof-id, verifier: caller }
            {
                timestamp: block-height,
                result: is-valid
            }
        )
        
        ;; Update verifier stats and award reputation
        (let
            (
                (current-balance (get balance (get-reputation-balance caller)))
            )
            (map-set verifiers
                { verifier: caller }
                (merge verifier-data {
                    total-verifications: (+ (get total-verifications verifier-data) u1),
                    successful-verifications: (if is-valid 
                        (+ (get successful-verifications verifier-data) u1)
                        (get successful-verifications verifier-data)),
                    reputation-score: (+ (get reputation-score verifier-data) VERIFICATION-REWARD)
                })
            )
            
            ;; Award reputation tokens to verifier
            (map-set reputation-balances
                { user: caller }
                { balance: (+ current-balance VERIFICATION-REWARD) }
            )
        )
        
        ;; Update total verifications
        (var-set total-verifications (+ (var-get total-verifications) u1))
        
        (ok true)
    )
)

;; Revoke credential
(define-public (revoke-credential (credential-id uint))
    (let
        (
            (caller tx-sender)
            (credential (unwrap! (map-get? credential-vaults { credential-id: credential-id }) ERR-CREDENTIAL-NOT-FOUND))
        )
        ;; Only owner or issuer can revoke
        (asserts! (or (is-eq caller (get owner credential))
                     (is-eq caller (get issuer credential)))
                 ERR-NOT-AUTHORIZED)
        
        ;; Deactivate credential
        (map-set credential-vaults
            { credential-id: credential-id }
            (merge credential { is-active: false })
        )
        
        (ok true)
    )
)

;; Transfer reputation tokens
(define-public (transfer-reputation (recipient principal) (amount uint))
    (let
        (
            (caller tx-sender)
            (sender-balance (get balance (get-reputation-balance caller)))
            (recipient-balance (get balance (get-reputation-balance recipient)))
        )
        ;; Check sufficient balance
        (asserts! (>= sender-balance amount) ERR-INSUFFICIENT-STAKE)
        
        ;; Update balances
        (map-set reputation-balances
            { user: caller }
            { balance: (- sender-balance amount) }
        )
        
        (map-set reputation-balances
            { user: recipient }
            { balance: (+ recipient-balance amount) }
        )
        
        (ok true)
    )
)

;; Contract initialization
(begin
    (var-set credential-nonce u0)
    (var-set proof-nonce u0)
    (var-set total-verifications u0)
)