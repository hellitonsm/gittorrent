import Lean.Data.Json

set_option warningAsError true

namespace GitTorrent

open Lean System

inductive Result where
  | passed
  | failed
  | inconclusive
  deriving DecidableEq, BEq

def verdict (results : List Result) : Result :=
  if results.any (fun r => decide (r = .failed)) then .failed
  else if results.isEmpty || results.any (fun r => decide (r = .inconclusive)) then .inconclusive
  else .passed

theorem passed_requires_evidence (results : List Result) (accepted : verdict results = .passed) :
    results ≠ [] ∧ ∀ result ∈ results, result = .passed := by
  have noFailure : ¬ results.any (fun r => decide (r = .failed)) = true := by
    intro h
    simp [verdict, h] at accepted
  have noGap : ¬ (results.isEmpty || results.any (fun r => decide (r = .inconclusive))) = true := by
    intro h
    simp [verdict, noFailure, h] at accepted
  refine ⟨?_, ?_⟩
  · intro h
    simp [h] at noGap
  · intro result present
    cases result with
    | passed => rfl
    | failed =>
      exact False.elim (noFailure (List.any_eq_true.mpr ⟨.failed, present, rfl⟩))
    | inconclusive =>
      have present' : results.any (fun r => decide (r = .inconclusive)) = true :=
        List.any_eq_true.mpr ⟨.inconclusive, present, rfl⟩
      exact False.elim (noGap (by simp [present']))

theorem failure_determines_verdict (results : List Result) (found : Result.failed ∈ results) :
    verdict results = .failed := by
  have detected : results.any (fun r => decide (r = .failed)) = true :=
    List.any_eq_true.mpr ⟨.failed, found, rfl⟩
  simp [verdict, detected]

private def Result.ofCheck (ok : Bool) : Result :=
  if ok then .passed else .failed

private def Result.label : Result → String
  | .passed => "PASSOU"
  | .failed => "FALHOU"
  | .inconclusive => "INCONCLUSIVO"

private structure Finding where
  requirement : String
  result : Result
  detail : String := ""

private def report (title : String) (findings : List Finding) : IO UInt32 := do
  for finding in findings do
    IO.println s!"[{finding.result.label}] {finding.requirement}"
    unless finding.detail.isEmpty do IO.println s!"  {finding.detail}"
  let result := verdict (findings.map (·.result))
  IO.println s!"{title}: {result.label}"
  pure <| match result with
    | .passed => 0
    | .failed => 1
    | .inconclusive => 2

/-- Projeção dos objetos gravados pela CLI. O verificador Rust resolve a assinatura. -/
structure Snapshot where
  digest : String
  author : String
  parents : List String
  verified : Bool

def checkSnapshot (history : List Snapshot) (snapshot : Snapshot) : Bool :=
  snapshot.verified &&
    snapshot.parents.all (fun digest => history.any (fun parent => parent.digest == digest))

def checkHistory (owner : String) (head : Snapshot) (ancestors : List Snapshot) : Bool :=
  (head.author == owner) && (head :: ancestors).all (checkSnapshot (head :: ancestors))

theorem checked_history (owner : String) (head : Snapshot) (ancestors : List Snapshot)
    (accepted : checkHistory owner head ancestors = true) :
    head.author = owner ∧
      ∀ snapshot ∈ head :: ancestors, snapshot.verified = true ∧
        ∀ digest ∈ snapshot.parents, ∃ parent ∈ head :: ancestors, parent.digest = digest := by
  simp only [checkHistory, Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at accepted
  refine ⟨accepted.1, fun snapshot present => ?_⟩
  have checked := accepted.2 snapshot present
  simpa only [checkSnapshot, Bool.and_eq_true, List.all_eq_true, List.any_eq_true,
    beq_iff_eq] using checked

inductive KeyStorage where
  | plaintext
  | encrypted
  | publicOnly
  deriving BEq

def KeyStorage.description : KeyStorage → String
  | .plaintext => "chave em claro"
  | .encrypted => "chave cifrada"
  | .publicOnly => "somente metadados públicos"

def protectedAtRest : KeyStorage → Bool
  | .plaintext => false
  | .encrypted | .publicOnly => true

def checkKeyStorage (observations : List KeyStorage) : Bool :=
  observations.all protectedAtRest

theorem plaintext_refutes_at_rest (observations : List KeyStorage)
    (found : KeyStorage.plaintext ∈ observations) : checkKeyStorage observations = false := by
  cases result : checkKeyStorage observations with
  | false => rfl
  | true =>
    have checks := List.all_eq_true.mp result
    have impossible := checks KeyStorage.plaintext found
    simp [protectedAtRest] at impossible

private def require (condition : Bool) (message : String) : IO Unit :=
  unless condition do throw (IO.userError message)

private def readJson (path : FilePath) : IO Json := do
  match Json.parse (← IO.FS.readFile path) with
  | .ok value => pure value
  | .error _ => throw (IO.userError "Artefato da CLI com JSON inválido.")

private def field (json : Json) (name : String) (decode : Json → Except String α) : IO α :=
  match json.getObjVal? name >>= decode with
  | .ok value => pure value
  | .error _ => throw (IO.userError s!"Campo ausente ou inválido: {name}")

private def runCli (binary : FilePath) (home cwd : FilePath) (args : Array String)
    (input : String := "") : IO UInt32 := do
  let child ← IO.Process.spawn {
    cmd := binary.toString, args, cwd := some cwd
    env := #[("HOME", some home.toString), ("USERPROFILE", some home.toString)]
    stdin := .piped, stdout := .null, stderr := .null
  }
  let child ← do
    let (stdin, child) ← child.takeStdin
    stdin.putStr input
    stdin.flush
    pure child
  child.wait

private def cli (binary : FilePath) (home cwd : FilePath) (args : Array String)
    (input : String := "") : IO Unit := do
  let status ← runCli binary home cwd args input
  require (status == 0) s!"A CLI falhou em {String.intercalate " " (args.toList.take 2)} ({status})."

private def readCommit (binary : FilePath) (root : FilePath) (digest : String) :
    IO Snapshot := do
  require (digest.length == 64 && digest.toList.all
    (fun c => c.isDigit || ('a' ≤ c && c ≤ 'f'))) "HEAD com hash inválido."
  let path := root / ".p2pgit" / s!"commit_{digest}.json"
  let json ← readJson path
  let author ← field json "author_pubkey" Json.getStr?
  let firstParent ← match json.getObjValD "parent_hash" with
    | .null => pure []
    | .str parent => pure [parent]
    | _ => throw (IO.userError "Primeiro pai inválido.")
  let mergeParents ← match json.getObjVal? "merge_parents" with
    | .error _ => pure []
    | .ok _ => field json "merge_parents" fromJson? (α := List String)
  let verified := (← runCli binary root root #["verify", path.toString]) == 0
  pure { digest, author, parents := firstParent ++ mergeParents, verified }

private def probeHistory (binary : FilePath) : IO Bool :=
  IO.FS.withTempDir fun root => do
    let repo := root / "repo"
    let password := "gittorrent-attestation-test-password"
    IO.FS.createDir repo
    cli binary root repo #["init"] password
    let identity ← readJson (repo / ".p2pgit" / "identity.json")
    let owner ← field identity "public_key_hex" Json.getStr?
    let address ← field identity "onion_like_address" Json.getStr?
    let headPath := repo / ".p2pgit" / "HEAD"
    IO.FS.writeFile (repo / "a.txt") "first"
    cli binary root repo #["commit", "-m", "first"] password
    let first := (← IO.FS.readFile headPath).trim
    IO.FS.writeFile (repo / "a.txt") "second"
    cli binary root repo #["commit", "-m", "second"] password
    let last := (← IO.FS.readFile headPath).trim
    cli binary root repo #["verify", ".", "--owner", address, "--chain"]
    let base ← readCommit binary repo first
    let head ← readCommit binary repo last
    cli binary root repo #["export", "--out", (root / "bundle.json").toString]
    cli binary root root #["clone", "bundle.json", "--out", "copy"]
    let clone := root / "copy"
    cli binary root clone #["verify", ".", "--owner", address, "--chain"]
    let cloneHead := (← IO.FS.readFile (clone / ".p2pgit" / "HEAD")).trim
    let cloned ← IO.FS.readFile (clone / "a.txt")
    cli binary root clone #["checkout", first]
    let restored ← IO.FS.readFile (clone / "a.txt")
    pure (first != last && base.parents.isEmpty && head.parents == [first] &&
      checkHistory owner head [base] && cloneHead == last && cloned == "second" && restored == "first")

private def buildExecutable (cargoArgs : Array String) : IO FilePath := do
  let output ← IO.Process.output {
    cmd := "cargo"
    args := cargoArgs ++ #["--locked", "--bin", "git_torrent", "--message-format=json"]
  }
  if output.exitCode != 0 then
    IO.eprint output.stderr
    throw (IO.userError "Falha na compilação do alvo Rust deste checkout.")
  for line in output.stdout.splitOn "\n" do
    if let .ok json := Json.parse line then
      if json.getObjValD "reason" == .str "compiler-artifact" &&
          (json.getObjValD "target").getObjValD "name" == .str "git_torrent" then
        if let .str executable := json.getObjValD "executable" then
          return ⟨executable⟩
  throw (IO.userError "Cargo não informou o executável da CLI.")

private def readerFinding : IO Finding := do
  let requirement := "P13 · Leitores simultâneos após recuperação"
  let test := "tests::readers_share_lock_after_recovery_when_no_recovery_is_needed"
  try
    let executable ← buildExecutable #["test", "--no-run"]
    let child ← IO.Process.spawn {
      cmd := executable.toString
      args := #["--exact", test]
      stdin := .null
      stdout := .piped
      stderr := .null
    }
    for _ in [:150] do
      if let some status ← child.tryWait then
        let lines := ((← child.stdout.readToEnd).splitOn "\n").map String.trim
        let result := if lines.contains s!"test {test} ... FAILED" then .failed
          else if status == 0 && lines.contains s!"test {test} ... ok" then .passed
          else .inconclusive
        return ⟨requirement, result, test⟩
      IO.sleep 100
    child.kill
    let _ ← child.wait
    pure ⟨requirement, .inconclusive, s!"{test} não concluiu em 15 segundos."⟩
  catch error =>
    pure ⟨requirement, .inconclusive, toString error⟩

private def rustTests (label : String) (args : Array String)
    (tests : List String) : IO (List String × Finding) := do
  IO.println s!"Executando {label}..."
  (← IO.getStdout).flush
  let output ← IO.Process.output {
    cmd := "cargo"
    args := #["test", "--locked", "--no-fail-fast"] ++ args ++
      #["--", "--format", "pretty", "--exact"] ++ tests.toArray
  }
  let lines := (output.stdout.splitOn "\n").map String.trim
  let passed := lines.filter (fun line => line.startsWith "test " && line.endsWith " ... ok")
  let failed := lines.filter (fun line => line.startsWith "test " && line.endsWith " ... FAILED")
  let result := if !failed.isEmpty then .failed
    else if output.exitCode == 0 && !passed.isEmpty then .passed else .inconclusive
  if output.exitCode != 0 then IO.eprint output.stderr
  let detail := s!"{passed.length} passaram e {failed.length} falharam nesta configuração."
  pure (lines, ⟨label, result, detail ++ (if failed.isEmpty then "" else "\n  " ++ String.intercalate "\n  " failed)⟩)

private def findingFromTests (lines : List String) (requirement : String) (tests : List String) : Finding :=
  let statuses := tests.map fun test =>
    let start := s!"test {test} ... "
    if lines.contains (start ++ "FAILED") then (test, Result.failed)
    else if lines.contains (start ++ "ok") then (test, Result.passed)
    else (test, Result.inconclusive)
  let detail := statuses.map fun (test, result) => s!"{test} ({result.label})"
  ⟨requirement, verdict (statuses.map (·.2)), String.intercalate ", " detail⟩

private def evaluateRust (label : String) (args : Array String)
    (requirements : List (String × List String)) : IO (List Finding) := do
  let (lines, suite) ← rustTests label args (requirements.flatMap (·.2))
  pure ((requirements.map (fun (name, tests) => findingFromTests lines name tests)) ++ [suite])

private def observe (requirement : String) (action : IO Bool) : IO Finding := do
  try
    pure ⟨requirement, Result.ofCheck (← action), ""⟩
  catch error =>
    pure ⟨requirement, .inconclusive, toString error⟩

private def classifyProfile (profile : Json) : IO KeyStorage := do
  let format ← field profile "format" Json.getStr?
  match format with
  | "plain-v1" =>
    let seed ← field profile "seed" Json.getArr?
    require (seed.size == 32) "Perfil em claro sem seed de 32 bytes."
    pure .plaintext
  | "pbkdf2-sha256-aes256gcm-v1" =>
    let salt ← field profile "salt" Json.getArr?
    let nonce ← field profile "nonce" Json.getArr?
    let ciphertext ← field profile "ciphertext" Json.getArr?
    require (salt.size == 16 && nonce.size == 12 && ciphertext.size == 48 &&
      (profile.getObjVal? "seed").isOk == false) "Formato de perfil cifrado inesperado."
    pure .encrypted
  | _ => throw (IO.userError "Formato de perfil desconhecido.")

private def probeKeys (binary : FilePath) : IO (List Finding) :=
  IO.FS.withTempDir fun home => do
    let repo := home / "repo"
    let password := "gittorrent-attestation-test-password"
    IO.FS.createDir repo
    let identityPath := repo / ".p2pgit" / "identity.json"
    let initWithoutPassword ← runCli binary home repo #["init"]
    let identityWrittenWithoutPassword ← identityPath.pathExists
    unless identityWrittenWithoutPassword do cli binary home repo #["init"] password
    let standalone ← readJson identityPath
    let standaloneStorage ←
      if (standalone.getObjVal? "private_key_hex").isOk then pure KeyStorage.plaintext
      else classifyProfile (← field standalone "signing_vault" Except.ok)
    IO.FS.writeFile (repo / "a.txt") "test snapshot"
    let wrongRepo ← runCli binary home repo #["commit", "-m", "incorrect password"] "wrong-password"
    let headWrittenWithWrongPassword ← (repo / ".p2pgit" / "HEAD").pathExists
    let correctRepo ← runCli binary home repo #["commit", "-m", "correct password"] password
    let profilePath := (".p2pgit" : FilePath) / "desktop" / "profile.json"
    let profileWithoutPassword ← runCli binary home home #["profile", "create"]
    let profileWrittenWithoutPassword ← (home / profilePath).pathExists
    unless profileWrittenWithoutPassword do cli binary home home #["profile", "create"] password
    let defaultProfile ← classifyProfile (← readJson (home / profilePath))
    let encryptedHome := home / "encrypted"
    IO.FS.createDir encryptedHome
    cli binary encryptedHome encryptedHome #["profile", "create"] password
    let withPassword ← classifyProfile (← readJson (encryptedHome / profilePath))
    let correct ← runCli binary encryptedHome encryptedHome #["profile", "unlock"] password
    let wrong ← runCli binary encryptedHome encryptedHome #["profile", "unlock"] "wrong-password"
    cli binary encryptedHome encryptedHome #["new", "managed"] password
    let managed ← readJson (encryptedHome / "managed" / ".p2pgit" / "identity.json")
    let _ ← field managed "public_key_hex" Json.getStr?
    let omitsKey := !(managed.getObjVal? "private_key_hex").isOk
    let rejectsEmpty := initWithoutPassword != 0 && !identityWrittenWithoutPassword &&
      profileWithoutPassword != 0 && !profileWrittenWithoutPassword
    let checksRepoPassword := wrongRepo != 0 && !headWrittenWithWrongPassword && correctRepo == 0
    let storage := s!"init: {standaloneStorage.description}. Perfil: {defaultProfile.description}. Senha ausente recusada: {rejectsEmpty}. Assinatura protegida: {checksRepoPassword}."
    pure [
      ⟨"S01 · Perfil com senha cifra a chave, exige a senha e omite o segredo dos metadados gerenciados",
        Result.ofCheck (withPassword == .encrypted && correct == 0 && wrong != 0 && omitsKey),
        s!"Perfil: {withPassword.description}. Senha correta: {correct == 0}. Senha errada recusada: {wrong != 0}. Omissão da chave: {omitsKey}."⟩,
      ⟨"S02 · Cifragem em repouso nos fluxos padrão de assinatura",
        Result.ofCheck (rejectsEmpty && checksRepoPassword && checkKeyStorage [standaloneStorage, defaultProfile]),
        storage⟩
    ]

private def probePublicExport (binary : FilePath) : IO Bool :=
  IO.FS.withTempDir fun home => do
    let repo := home / "repo"
    IO.FS.createDir repo
    let password := "gittorrent-attestation-test-password"
    cli binary home repo #["init"] password
    IO.FS.writeFile (repo / "a.txt") "public text"
    cli binary home repo #["commit", "-m", "public"] password
    cli binary home repo #["export", "--out", (home / "bundle.json").toString]
    cli binary home home #["clone", "bundle.json", "--out", "copy"]
    let bundle ← IO.FS.readFile (home / "bundle.json")
    let metadata := home / "copy" / ".p2pgit"
    let entries ← metadata.readDir
    let hasIdentity := entries.any (·.fileName == "identity.json")
    let noPrivateKey ← if hasIdentity then do
      let clone ← readJson (metadata / "identity.json")
      pure ((clone.getObjValD "private_key_hex").isNull &&
        (clone.getObjValD "signing_vault").isNull)
    else pure true
    pure ((bundle.splitOn "\"signing_vault\"").length == 1 &&
      (bundle.splitOn "\"private_key_hex\"").length == 1 &&
      noPrivateKey)

private def externalOutput (args : IO.Process.SpawnArgs) : IO (Option IO.Process.Output) := do
  try
    pure (some (← IO.Process.output args))
  catch error =>
    IO.eprintln s!"{args.cmd}: {error}"
    pure none

private def dependencyFinding : IO Finding := do
  let requirement := "S09 · Vulnerabilidades conhecidas nas dependências Rust"
  let output ← externalOutput { cmd := "cargo", args := #["audit", "--json"] }
  let some output := output | return ⟨requirement, .inconclusive, "cargo audit indisponível."⟩
  if let .ok json := Json.parse output.stdout then
    let vulnerabilities := json.getObjValD "vulnerabilities"
    match (vulnerabilities.getObjValD "found").getBool? with
    | .ok true =>
      let names := ((vulnerabilities.getObjValD "list").getArr?.toOption.getD #[]).toList.filterMap
        fun entry => do
          let id ← ((entry.getObjValD "advisory").getObjValD "id").getStr?.toOption
          let package := entry.getObjValD "package"
          let name ← (package.getObjValD "name").getStr?.toOption
          let version ← (package.getObjValD "version").getStr?.toOption
          pure s!"{id} ({name} {version})"
      return ⟨requirement, .failed, String.intercalate ", " names⟩
    | .ok false =>
      if output.exitCode == 0 then
        return ⟨requirement, .passed, "Consulta ao banco RustSec concluída."⟩
    | .error _ => pure ()
  if !output.stderr.isEmpty then IO.eprint output.stderr
  pure ⟨requirement, .inconclusive, "cargo audit não retornou um resultado verificável."⟩

private def webTests (binary : FilePath) : IO (List String) := do
  let output ← externalOutput {
    cmd := "bun"
    args := #["test"]
    cwd := some "gui-web"
    env := #[("GUI_WEB_TEST_BACKEND", some binary.toString), ("NO_COLOR", some "1")]
  }
  match output with
  | none => pure []
  | some output =>
    pure (((output.stdout ++ "\n" ++ output.stderr).splitOn "\n").map String.trim)

private def webFinding (lines : List String) (requirement : String) (tests : List String) : Finding :=
  let cases := tests.map fun name =>
    let isOutcome (status : String) (line : String) :=
      line.startsWith status && (line.splitOn name).length > 1
    if lines.any (isOutcome "(fail)") then (name, Result.failed)
    else if lines.any (isOutcome "(pass)") then (name, Result.passed)
    else (name, Result.inconclusive)
  let detail := cases.map fun (name, result) => s!"{name} ({result.label})"
  ⟨requirement, verdict (cases.map (·.2)), String.intercalate ", " detail⟩

private def desktopFinding (binary : FilePath) (requirement check : String) : IO Finding := do
  IO.println s!"Executando {check}..."
  (← IO.getStdout).flush
  let output ← externalOutput {
    cmd := "go"
    args := #["test", "-tags", "ci", "-json", "-count=1", "-timeout=3m", "-run", s!"^{check}$", "./..."]
    cwd := some "gui-go"
    env := #[("GITTORRENT_TEST_BACKEND", some binary.toString), ("GITTORRENT_PREVIEW", none)]
  }
  let some output := output | return ⟨requirement, .inconclusive, check⟩
  let events := (output.stdout.splitOn "\n").filterMap (fun line => (Json.parse line).toOption)
  let caseRan := events.any fun event =>
    event.getObjValD "Test" == .str check && event.getObjValD "Action" == .str "pass"
  let caseFailed := events.any (fun event =>
    (event.getObjValD "Test").getStr?.isOk && event.getObjValD "Action" == .str "fail")
  if output.exitCode != 0 then IO.eprint output.stderr
  let result := if caseFailed then .failed
    else if output.exitCode == 0 && caseRan then .passed else .inconclusive
  pure ⟨requirement, result, check ++ " (driver de teste do Fyne)"⟩

private def commandFinding (name : String) (args : IO.Process.SpawnArgs) : IO Finding := do
  IO.println s!"Executando {name}..."
  (← IO.getStdout).flush
  let some output ← externalOutput args | return ⟨name, .inconclusive, s!"{args.cmd} indisponível."⟩
  let result := match output.exitCode with
    | 0 => Result.passed
    | 77 => Result.inconclusive
    | _ => Result.failed
  pure ⟨name, result, (output.stdout ++ output.stderr).trim⟩

private def nativeFinding : IO Finding := do
  let name := "P12 · Instalação, parada e reinício no Service Control Manager"
  if !Platform.isWindows then
    return ⟨name, .inconclusive, "O ensaio nativo automatizado requer Windows."⟩
  let mode ← IO.getEnv "GITTORRENT_TEST_NATIVE_SCM"
  if mode != some "1" && mode != some "elevate" then
    return ⟨name, .inconclusive, "Requer GITTORRENT_TEST_NATIVE_SCM=1 (elevado) ou elevate (consentimento do Windows)."⟩
  try
    let binary ← buildExecutable #["build", "--features", "network"]
    commandFinding name {
      cmd := "pwsh"
      args := #["-NoProfile", "-NonInteractive", "-File", "verification/native-service.ps1", "-Binary", binary.toString] ++
        (if mode == some "elevate" then #["-Elevate"] else #[])
    }
  catch error =>
    pure ⟨name, .inconclusive, toString error⟩

private def pythonMemoryFinding : IO Finding := do
  let python := (← IO.getEnv "GITTORRENT_PYTHON").getD (if Platform.isWindows then "python" else "python3")
  commandFinding "S11 · Limpeza do buffer retido e do candidato recusado na interface Python" {
    cmd := python
    cwd := some "gui"
    args := #["-B", "-m", "unittest", "test_desktop.SecretLifetimeTests"]
  }

private def purpose (binary : FilePath) : IO UInt32 := do
  let history ← observe "P01 · Commit assinado, histórico, exportação, clone e checkout" (probeHistory binary)
  let localResults ← evaluateRust "Testes funcionais Rust" #["--bin", "git_torrent",
    "--test", "provenance", "--test", "manifest_recovery", "--test", "recovery"] [
    ("P02 · Fork com origem, PR e merge que preservam os dois pais",
      ["fork_keeps_source_signature_and_approval_checks_both_signatures",
        "approval_requires_a_local_ancestor_and_preserves_independent_changes"]),
    ("P04 · Manifesto de binários, magnet e verificação antes da instalação",
      ["add_binary_hashes_file_after_recovery", "repo::tests::magnet_link_is_well_formed",
        "tests::binary_is_replaced_only_after_both_hashes_match"]),
    ("P05 · Registro de dependência fixada no manifesto",
      ["add_dep_recovers_pending_transaction_before_updating_manifest"]),
    ("P06 · Reserva, resolução, recuperação e transferência de nomes",
      ["naming::tests::signed_registry_roundtrip_registers_and_resolves",
        "naming::tests::signed_recovery_and_transfer_protocol_roundtrip",
        "resumes_with_the_same_identity_after_the_registry_commits"]),
    ("P08 · Geração de configuração e definições de serviço",
      ["service::tests::unit_contains_stable_command_and_restart_policy",
        "service::launchd_tests::launchd_unit_escapes_paths_and_keeps_daemon_configuration_file_based",
        "service::tests::windows_installer_uses_per_service_accounts_and_scoped_acls"]),
    ("P12 · Execução, parada e reinício do registry com dados persistidos",
      ["service::tests::registry_service_starts_stops_and_restarts_with_same_identity"])
  ]
  let networkResults ← evaluateRust "Testes funcionais Rust com DHT"
    #["--features", "network", "--bin", "git_torrent"] [
    ("P03 · Objetos e PRs na DHT e validação do formato de alias assinado",
      ["p2p::tests::two_nodes_fetch_complete_signed_merge_across_identities",
        "network::tests::alias_record_signature_roundtrip", "p2p::tests::publish_pr_is_visible_through_list_prs",
        "p2p::tests::publish_pr_retry_repairs_missing_index_entry"]),
    ("P07 · Inicialização do transporte e conexão por relay local",
      ["p2p::tests::relay_aware_behaviour_initializes_without_configured_relays",
        "p2p::tests::relay_circuit_connects_clients_on_loopback"]),
    ("P11 · Montagem recursiva a partir de nós Kademlia locais",
      ["tests::recursively_mounts_pinned_dependencies_from_dht"])
  ]
  let readers ← readerFinding
  let web ← webTests binary
  let desktop ← desktopFinding binary "P10 · Interface Go integrada à CLI e ao perfil cifrado"
    "TestGoClientUsesEncryptedRustProfile"
  let torrent ← commandFinding "P11 · Transferência BitTorrent real, verificação de hashes e preservação do destino" {
    cmd := "bun"
    args := #["verification/torrent.ts", binary.toString]
  }
  let native ← nativeFinding
  report "Propósito do programa" ([history] ++ localResults ++ networkResults ++ [
    webFinding web "P09 · API web integrada à CLI Rust"
      ["encrypted identity, signed commits, fork ancestry, verification and remembered repositories"],
    desktop,
    torrent,
    native,
    readers
  ])

private def security (binary : FilePath) : IO UInt32 := do
  let keys ← try probeKeys binary catch error =>
    pure [⟨"S01–S02 · Ensaio de armazenamento e desbloqueio", .inconclusive, toString error⟩]
  let web ← webTests binary
  let publicCopy ← observe "S10 · Exportação e clone sem a chave privada do repositório de origem"
    (probePublicExport binary)
  let permissionTest := if Platform.isWindows then "fsutil::tests::restrict_owner_readwrite_sets_a_windows_dacl"
    else "fsutil::tests::restrict_owner_readwrite_is_mode_600"
  let securityResults ← evaluateRust "Testes de segurança Rust" #["--bin", "git_torrent",
    "--test", "provenance", "--test", "desktop", "--test", "checkout_safety",
    "--test", "transaction_recovery"] [
    ("S03 · Restrição de acesso, arquivo novo sem sobrescrita e backups privados",
      [permissionTest, "fsutil::tests::read_private_json_restricts_existing_identity_files",
        "fsutil::tests::write_noclobber_creates_new_secret_and_does_not_clobber",
        "mnemonic_restores_existing_signer_and_exports_private_backups",
        "protecting_legacy_profile_and_repository_preserves_signing_keys"]),
    ("S04 · Adulteração, signatário incorreto e histórico incompleto são recusados",
      ["commit_signature_rejects_changes_to_each_signed_field",
        "another_master_key_cannot_sign_an_existing_managed_repository",
        "portable_bundle_verifies_owner_and_full_fork_history",
        "provenance::tests::graph_authenticates_fork_boundary_and_requires_every_object",
        "network::tests::object_namespace_authenticates_cross_identity_history_without_weakening_head",
        "repo::tests::pr_rejects_signed_lies_about_head_base_and_proof"]),
    ("S05 · Limites de conteúdo, caminhos confinados e escrita recuperável",
      ["repo::tests::oversized_commit_is_rejected", "network::tests::guard_deny_all_blocks_suspicious_content",
        "safe_path::tests::rejects_traversal_absolute_and_windows_paths", "worktree::tests::rejects_nonportable_and_metadata_paths",
        "checkout_refuses_local_modification_and_changes_nothing", "checkout_refuses_untracked_file_at_target_path",
        "new_process_recovers_each_persisted_transaction_boundary", "tests::binary_is_replaced_only_after_both_hashes_match"]),
    ("S06 · Autoridade de HEAD/aliases e recusa de retrocesso e downgrade",
      ["trust::tests::cached_heads_reject_rollback_conflicts_and_protocol_downgrade",
        "trust::tests::aliases_are_bound_to_query_owner_and_monotonic_sequence",
        "network::tests::alias_rejects_a_valid_signature_by_someone_other_than_target_owner"]),
    ("S07 · TLS do registry e autorização de recuperação e transferência",
      ["naming::tests::server_refuses_remote_plaintext_and_allows_loopback_plaintext",
        "naming::tests::tls_exchange_rejects_hostname_mismatch", "naming::tests::tls_exchange_rejects_untrusted_certificate",
        "naming::tests::tls_client_does_not_fall_back_to_plaintext",
        "naming::tests::recovery_requires_registered_offline_signature_and_advances_version",
        "naming::tests::transfer_requires_both_old_and_new_owner_signatures"]),
    ("S11 · Leitura de segredos sem realocação e assinatura sem cópia hexadecimal",
      ["fsutil::tests::secret_reader_reuses_one_allocation_and_detects_overflow",
        "identity::tests::transient_signer_never_encodes_its_seed_in_the_identity",
        "identity::tests::loaded_signer_discards_legacy_hex_after_conversion"])
  ]
  let dependencies ← dependencyFinding
  let goMemory ← desktopFinding binary "S11 · Limpeza do buffer de senha da interface Go"
    "TestDesktopWipesPasswordBuffersOnReplacementAndLock"
  let goRecovery ← desktopFinding binary "S11 · Limpeza das palavras de recuperação ao fechar o assistente Go"
    "TestOnboardingShowsWordsBeforeProtectionAndClearsOnClose"
  let goPrivatePipe ← desktopFinding binary "S11 · Recuperação binária da interface Go pela CLI real"
    "TestGoClientUsesEncryptedRustProfile"
  let pythonMemory ← pythonMemoryFinding
  let result ← report "Requisitos de segurança" (keys ++ securityResults ++ [
    webFinding web "S08 · API web isola sessões e protege rotas e operações locais"
      ["rejects cross-origin requests, forged hosts, missing CSRF and oversized bodies",
        "does not share an unlocked identity between browser sessions",
        "rejects invalid repository names, unsafe backups and escaping commit symlinks"],
    dependencies,
    publicCopy,
    webFinding web "S11 · Limpeza dos buffers de recuperação e senha controlados pela API web"
      ["wipes binary recovery input, output and session password buffers",
        "wipes transport chunks on success and rejection"],
    goMemory,
    goRecovery,
    goPrivatePipe,
    pythonMemory,
    webFinding web "S12 · O estado da API web omite dados privados do perfil"
      ["keeps recovery secrets out of public API state"]
  ])
  IO.println "\nMemória fora do controle do GitTorrent · registro informativo"
  IO.println "  Navegador e widgets: os ensaios observam buffers e campos acessíveis ao GitTorrent. O apagamento de cópias internas dessas plataformas não foi verificado."
  IO.println "  Bibliotecas e sistema operacional: o apagamento de cópias internas dos runtimes, das bibliotecas, dos pipes e do sistema não foi verificado."
  pure result

end GitTorrent

def main (args : List String) : IO UInt32 := do
  try
    match args with
    | ["purpose"] => GitTorrent.purpose (← GitTorrent.buildExecutable #["build"])
    | ["security"] => GitTorrent.security (← GitTorrent.buildExecutable #["build"])
    | _ => throw (IO.userError "Uso: lean --run verification/Attestation.lean purpose|security")
  catch error =>
    IO.eprintln s!"Atestação inconclusiva: {error}"
    pure 2
