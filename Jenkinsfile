// CI/CD pipeline of mnmsw-sample-app, run by the in-cluster Jenkins as the job `mnmsw-sample-app` (defined as code in
// platform/jenkins/values.yaml of https://github.com/iam-sebastien/mnmsw-k8s). It is step 2 of the DevSecOps pipeline
// in that repository's docs/roadmap.md:
//
//   Source      Gitleaks: secrets anywhere in the git history    ci-tools              (cached on 2 nodes)
//   Source      Trivy: vulnerable dependencies, misconfigured     Trivy                 (big)
//               Dockerfile, dependency licences
//   Test        unit tests with coverage                         python image          (small)
//   Source      SonarQube: static analysis of the code, with     sonar-scanner         (~400 MB)
//               the coverage the tests just wrote (so it runs
//               AFTER the tests, not before them)
//   Build       build the Dockerfile and push it to Nexus        Kaniko                (25 MB)
//   Scan        Trivy on the pushed image, and its SBOM          Trivy                 (big)
//   Sign        Cosign signs the image, attests the SBOM, and    Cosign                (small)
//               checks both again
//   Deliver     with UP_TO=deliver: hands the signed image to     (no pod)
//               the job mnmsw-sample-app-deliver, which opens
//               the pull requests for staging and production,
//               scans staging with OWASP ZAP and waits for an
//               approval (Jenkinsfile.deliver)
//
// The source checks run on EVERY run unless the parameter SOURCE_CHECKS narrows them (none, one tool, or all, which is
// the default). Gitleaks fails the run on any finding. Trivy and SonarQube are REPORT-ONLY for now, like the image
// scan, until somebody has read what they say about this code. SonarQube needs its own optional Secret (below).
//
// MANUAL for now, in steps. The 7 cluster nodes share one HDD, and pulling a big image is what stalled the control
// plane during the Phase 3 rollout, so each tool image is introduced alone: run UP_TO=test, then build, then scan,
// then sign, with the control plane calm in between. Each run goes UP TO the stage it names (the scan needs the image
// the build pushed, so a scan run builds first).
//
// Two optional Secrets in the `ci` namespace switch the later stages on, like the Nexus and SonarQube ones in the
// mnmsw-k8s pipelines (a missing Secret makes a stage say so and skip; it never fails the run):
//   registry-push  a Docker config.json for registry.lab.internal      scripts/seal-registry-push.sh in mnmsw-k8s
//                  without it the Build stage builds the image but does NOT push it, and Scan and Sign do not run
//   cosign-key     cosign.key + its password + cosign.pub               scripts/seal-cosign-key.sh in mnmsw-k8s
//   sonarqube-scanner-mnmsw-sample-app   a SonarQube Project Analysis Token for the project `mnmsw-sample-app`
//                  without it the SonarQube stage says it skipped       scripts/seal-sonarqube-scanner.sh --project mnmsw-sample-app
//
// REPORT-ONLY for now: Trivy exits 0 whatever it finds (TRIVY_EXIT_CODE), because nobody has seen what it says
// about this image yet. After the first findings are read, set it to 1 (with a .trivyignore for what is accepted),
// and the scan will fail the run BEFORE the image is signed. An image that is pushed but not signed has not passed.
//
// A signed image here carries a key-based Cosign signature with NO public transparency log: this cluster has no
// OIDC identity for keyless signing, and the registry is private, so uploading image names to the public log
// would only leak them. Verification therefore passes --insecure-ignore-tlog (the flag is named for what it does:
// there is no log entry to check). The public key is platform/jenkins/cosign.pub in mnmsw-k8s.
// Cosign is pinned to v3.1.6, whose `sign` and `attest` still accept the deprecated flags used below (they are
// removed in Cosign v4). The old signature format is used on purpose: it is a plain image tag (`sha256-<digest>.sig`)
// that any registry stores, while the newer bundle format needs the OCI "referrers" API, which Nexus Community
// Edition may not have (not checked).
//
// Every container but Kaniko runs as uid 1000 with no privileges, and every container states requests and limits
// (the cluster's admission policies and the `ci` quota ask for that). KANIKO RUNS AS ROOT inside its container: it
// unpacks the base image into its own filesystem, which a non-root user cannot do. It is not privileged and has only
// the container runtime's default capabilities, so the namespace's Pod Security level (baseline) admits it, and the
// cluster's run-as-non-root policy (warn and audit only) warns about it. Kaniko's own documentation says it does not
// make untrusted builds safe: this pipeline builds only code from this repository's main branch.
// Images are pinned by tag AND digest.

// How far this run goes. A run that Jenkins starts before it knows the parameter gets the default: test.
def reaches(String stageName) {
  def order = ['test': 1, 'build': 2, 'scan': 3, 'sign': 4, 'deliver': 5]
  return order[params.UP_TO ?: 'test'] >= order[stageName]
}

// Which source checks run: SOURCE_CHECKS is all (default), none, or the name of one. A run that Jenkins starts before
// it knows the parameter gets the default: all.
def wants(String check) {
  def chosen = params.SOURCE_CHECKS ?: 'all'
  return chosen == 'all' || chosen == check
}

pipeline {
  agent none

  parameters {
    choice(name: 'UP_TO', choices: ['test', 'build', 'scan', 'sign', 'deliver'],
           description: 'The last stage to run. Each stage after test starts a pod with its own tool image: run them one at a time the first time, with the control plane calm in between.')
    choice(name: 'SOURCE_CHECKS', choices: ['all', 'gitleaks', 'trivy', 'sonarqube', 'none'],
           description: 'Which checks of the source code run before the image is built. Trivy and SonarQube each start a pod with a big image of their own: if the control plane is not calm, run them one at a time.')
  }

  options {
    timeout(time: 30, unit: 'MINUTES')
    disableConcurrentBuilds()
    buildDiscarder(logRotator(numToKeepStr: '20'))
  }

  environment {
    REGISTRY        = 'registry.lab.internal'
    IMAGE_NAME      = 'mnmsw-sample-app'
    // 0 = report only. 1 = fail the Scan stage when Trivy finds a HIGH or CRITICAL issue that has a fix.
    TRIVY_EXIT_CODE = '0'
  }

  stages {
    stage('Source: secrets in the git history (Gitleaks)') {
      when {
        beforeAgent true
        expression { wants('gitleaks') }
      }
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: tools
      image: ghcr.io/iam-sebastien/ci-tools:1.34.13-c7807ded6a47
      command: ["sleep"]
      args: ["infinity"]
      resources:
        requests: { cpu: 250m, memory: 512Mi }
        limits: { cpu: "1", memory: 1Gi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
'''
        }
      }
      steps {
        checkout scm
        container('tools') {
          // The whole history, not only this commit: a secret removed in a later commit is still in the history. The
          // finding is redacted in the log. Unlike the two scanners below this one FAILS the run: there is no
          // acceptable secret to leave in a repository. The same image runs the same check on mnmsw-k8s.
          sh 'gitleaks git --verbose --redact --no-banner .'
        }
      }
    }

    stage('Source: dependencies, Dockerfile, licences (Trivy)') {
      when {
        beforeAgent true
        expression { wants('trivy') }
      }
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  volumes:
    - name: tmp
      emptyDir: {}
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: trivy
      image: ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
      command: ["sleep"]
      args: ["3600"]
      env:
        - { name: HOME, value: /tmp }
        - { name: TRIVY_CACHE_DIR, value: /tmp/trivy-cache }
      resources:
        requests: { cpu: 250m, memory: 512Mi }
        limits: { cpu: "1", memory: 2Gi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
'''
        }
      }
      steps {
        checkout scm
        container('trivy') {
          // vuln: the pinned dependencies with a known fix. misconfig: the Dockerfile. license: the licences of those
          // dependencies. Secrets are Gitleaks' job (the stage before), so the secret scanner is off. This is the same
          // image and flags as the repository scan in mnmsw-k8s (Jenkinsfile.security), so it is pulled once for both.
          sh '''
            trivy --version
            trivy fs --no-progress \
              --scanners vuln,misconfig,license \
              --severity HIGH,CRITICAL --ignore-unfixed \
              --skip-dirs .git \
              --exit-code "$TRIVY_EXIT_CODE" \
              .
          '''
        }
      }
    }

    stage('Test') {
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  volumes:
    - name: tmp
      emptyDir: {}
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: python
      image: docker.io/library/python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
      command: ["sleep"]
      args: ["3600"]
      env:
        - { name: HOME, value: /tmp }
        - { name: PATH, value: "/tmp/.local/bin:/usr/local/bin:/usr/bin:/bin" }
        - { name: PYTHONDONTWRITEBYTECODE, value: "1" }
        - { name: PIP_DISABLE_PIP_VERSION_CHECK, value: "1" }
      resources:
        requests: { cpu: 100m, memory: 128Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
'''
        }
      }
      steps {
        checkout scm
        sh 'git log -1 --format="%h %an: %s"'
        container('python') {
          // The test tool is installed with `--require-hashes` like the runtime dependency in the image.
          // `coverage xml` is for the SonarQube stage that comes later.
          sh '''
            python --version
            pip install --user --require-hashes -r requirements-dev.txt
            python -m coverage run --branch --source=app -m unittest discover -s tests -t . -v
            python -m coverage report
            python -m coverage xml
          '''
        }
        archiveArtifacts artifacts: 'coverage.xml', allowEmptyArchive: true
        // The SonarQube stage runs in another pod and needs this file.
        stash name: 'coverage', includes: 'coverage.xml', allowEmpty: true
      }
    }

    stage('Source: static analysis (SonarQube)') {
      when {
        beforeAgent true
        expression { wants('sonarqube') }
      }
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  volumes:
    - name: tmp
      emptyDir: {}
    - name: sonarqube-scanner
      secret:
        secretName: sonarqube-scanner-mnmsw-sample-app
        optional: true
        defaultMode: 0440
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: sonar
      image: docker.io/sonarsource/sonar-scanner-cli:12.5.0.4351_8.5.0@sha256:8bb84373f00346f9a579adb7ccb2999f8cd050ab7167fa9ae08a16069de03c84
      command: ["sleep"]
      args: ["3600"]
      env:
        - { name: HOME, value: /tmp }
        - { name: SONAR_USER_HOME, value: /tmp/.sonar }
        - { name: SONAR_HOST_URL, value: "http://sonarqube-sonarqube.sonarqube.svc.cluster.local:9000" }
        - { name: SONAR_SCANNER_JAVA_OPTS, value: "-Xmx1g" }
      resources:
        requests: { cpu: 250m, memory: 768Mi }
        limits: { cpu: "1", memory: 2Gi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
        - { name: sonarqube-scanner, mountPath: /run/sonarqube-scanner, readOnly: true }
'''
        }
      }
      steps {
        checkout scm
        // The coverage report the Test stage wrote (a different pod, so it was stashed there).
        unstash 'coverage'
        container('sonar') {
          script {
            // The token is the Secret `sonarqube-scanner-mnmsw-sample-app`, OPTIONAL like the others: until it exists
            // this stage says it skips. A SonarQube Project Analysis Token is bound to ONE project, which is why this
            // app has its own and not the one of mnmsw-k8s. No -x in the shebang: the shell would print the token.
            if (sh(returnStatus: true, script: 'test -r /run/sonarqube-scanner/token') == 0) {
              sh '''#!/bin/sh -e
                SONAR_TOKEN="$(cat /run/sonarqube-scanner/token)"
                export SONAR_TOKEN
                sonar-scanner -Dsonar.projectBaseDir="$PWD"
              '''
            } else {
              echo 'SKIPPED: no Secret ci/sonarqube-scanner-mnmsw-sample-app, so nothing is analysed. See scripts/seal-sonarqube-scanner.sh --project mnmsw-sample-app in mnmsw-k8s.'
            }
          }
        }
      }
    }

    stage('Build and push image (Kaniko)') {
      when {
        beforeAgent true
        expression { reaches('build') }
      }
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  volumes:
    - name: lab-ca
      configMap:
        name: lab-ca
    - name: registry-push
      secret:
        secretName: registry-push
        optional: true
        defaultMode: 0440
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: kaniko
      image: ghcr.io/osscontainertools/kaniko:v1.29.3-debug@sha256:b9229ece04c20943b9e18b01d7d9872ad65dcc633681a5109022f65b545c02a9
      command: ["/busybox/cat"]
      tty: true
      resources:
        requests: { cpu: 250m, memory: 512Mi }
        limits: { cpu: "1", memory: 2Gi }
      securityContext:
        allowPrivilegeEscalation: false
      volumeMounts:
        - { name: lab-ca, mountPath: /etc/lab-ca/ca.crt, subPath: ca.crt, readOnly: true }
        - { name: registry-push, mountPath: /kaniko/.docker, readOnly: true }
'''
        }
      }
      steps {
        checkout scm
        script {
          env.GIT_SHA = sh(returnStdout: true, script: 'git rev-parse HEAD').trim()
          // The tag says which commit and which run made the image. A rerun of the same commit gets a new tag, so
          // it also works when the Nexus repository does not allow redeploying a tag.
          env.IMAGE_TAG = "${env.GIT_SHA.take(12)}-${env.BUILD_NUMBER}"
          env.IMAGE_REF = ''
        }
        container('kaniko') {
          script {
            // The credential is the Secret `registry-push`, a Docker config.json mounted as a file. It is OPTIONAL:
            // without it the image is built (which proves the Dockerfile) but not pushed.
            if (sh(returnStatus: true, script: 'test -r /kaniko/.docker/config.json') == 0) {
              sh '''
                /kaniko/executor \
                  --context "dir://$PWD" --dockerfile Dockerfile \
                  --build-arg APP_VERSION="$IMAGE_TAG" \
                  --label org.opencontainers.image.revision="$GIT_SHA" \
                  --registry-certificate "$REGISTRY=/etc/lab-ca/ca.crt" \
                  --destination "$REGISTRY/$IMAGE_NAME:$IMAGE_TAG" \
                  --digest-file "$PWD/image.digest"
                chmod 0644 "$PWD/image.digest"
              '''
              // Later stages use the DIGEST, not the tag: a tag can be moved, a digest cannot.
              env.IMAGE_REF = "${env.REGISTRY}/${env.IMAGE_NAME}@" + readFile('image.digest').trim()
              echo "Pushed ${env.IMAGE_REF} (tag ${env.IMAGE_TAG})"
            } else {
              echo 'NOT PUSHED: no Secret ci/registry-push (see scripts/seal-registry-push.sh in mnmsw-k8s). Building only, to prove the Dockerfile; Scan and Sign will not run.'
              sh '''
                /kaniko/executor \
                  --context "dir://$PWD" --dockerfile Dockerfile \
                  --build-arg APP_VERSION="$IMAGE_TAG" \
                  --label org.opencontainers.image.revision="$GIT_SHA" \
                  --destination "$REGISTRY/$IMAGE_NAME:$IMAGE_TAG" \
                  --no-push
              '''
            }
          }
        }
      }
    }

    stage('Scan image and make the SBOM (Trivy)') {
      when {
        beforeAgent true
        expression { reaches('scan') && env.IMAGE_REF }
      }
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  volumes:
    - name: tmp
      emptyDir: {}
    - name: lab-ca
      configMap:
        name: lab-ca
    - name: registry-push
      secret:
        secretName: registry-push
        optional: true
        defaultMode: 0440
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: trivy
      image: ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
      command: ["sleep"]
      args: ["3600"]
      env:
        - { name: HOME, value: /tmp }
        - { name: TRIVY_CACHE_DIR, value: /tmp/trivy-cache }
        # Where Trivy finds the registry login (config.json), and the lab CA next to the system CAs: the vulnerability
        # database still downloads from a public host, the image is read from registry.lab.internal.
        - { name: DOCKER_CONFIG, value: /run/registry-push }
        - { name: SSL_CERT_DIR, value: /etc/lab-ca }
      resources:
        requests: { cpu: 250m, memory: 512Mi }
        limits: { cpu: "1", memory: 2Gi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
        - { name: lab-ca, mountPath: /etc/lab-ca/ca.crt, subPath: ca.crt, readOnly: true }
        - { name: registry-push, mountPath: /run/registry-push, readOnly: true }
'''
        }
      }
      steps {
        container('trivy') {
          // The image is read straight from the registry (--image-src remote: there is no container runtime here).
          // First the vulnerability report, then the SBOM (CycloneDX) of the same image, which Cosign attests next.
          sh '''
            trivy --version
            trivy image --no-progress --image-src remote \
              --severity HIGH,CRITICAL --ignore-unfixed \
              --exit-code "$TRIVY_EXIT_CODE" \
              "$IMAGE_REF"
            trivy image --no-progress --image-src remote \
              --format cyclonedx --output sbom.cdx.json \
              "$IMAGE_REF"
          '''
        }
        archiveArtifacts artifacts: 'sbom.cdx.json'
        stash name: 'sbom', includes: 'sbom.cdx.json'
      }
    }

    stage('Sign image and attest the SBOM (Cosign)') {
      when {
        beforeAgent true
        expression { reaches('sign') && env.IMAGE_REF }
      }
      agent {
        kubernetes {
          yaml '''
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: { type: RuntimeDefault }
  volumes:
    - name: tmp
      emptyDir: {}
    - name: lab-ca
      configMap:
        name: lab-ca
    - name: registry-push
      secret:
        secretName: registry-push
        optional: true
        defaultMode: 0440
    - name: cosign-key
      secret:
        secretName: cosign-key
        optional: true
        defaultMode: 0440
  containers:
    - name: jnlp
      image: docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk25
      resources:
        requests: { cpu: 100m, memory: 256Mi }
        limits: { cpu: 500m, memory: 512Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
    - name: cosign
      image: ghcr.io/sigstore/cosign/cosign:v3.1.6-dev@sha256:92c6e36fa840ec72f6c54a2c064a9de5c64fd6f489ce7eaa04641c8ee84cca58
      command: ["sleep"]
      args: ["3600"]
      env:
        - { name: HOME, value: /tmp }
        - { name: DOCKER_CONFIG, value: /run/registry-push }
        - { name: SSL_CERT_DIR, value: /etc/lab-ca }
      resources:
        requests: { cpu: 50m, memory: 64Mi }
        limits: { cpu: 250m, memory: 256Mi }
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
        - { name: lab-ca, mountPath: /etc/lab-ca/ca.crt, subPath: ca.crt, readOnly: true }
        - { name: registry-push, mountPath: /run/registry-push, readOnly: true }
        - { name: cosign-key, mountPath: /run/cosign-key, readOnly: true }
'''
        }
      }
      steps {
        unstash 'sbom'
        container('cosign') {
          script {
            // The key is the Secret `cosign-key`, OPTIONAL: until it exists this stage says it skips
            // (scripts/seal-cosign-key.sh in mnmsw-k8s). The shebang has no -x: with the shell's trace the key's
            // password would be printed.
            if (sh(returnStatus: true, script: 'test -r /run/cosign-key/cosign.key') == 0) {
              sh '''#!/bin/sh -e
                COSIGN_PASSWORD="$(cat /run/cosign-key/cosign.password)"
                export COSIGN_PASSWORD
                # Key-based signing without any Sigstore service: no signing config, no transparency log, the old
                # signature format (see the header). All three flags are deprecated and still work in v3.
                OFFLINE="--use-signing-config=false --tlog-upload=false --new-bundle-format=false"
                cosign version
                cosign sign --yes --key /run/cosign-key/cosign.key $OFFLINE "$IMAGE_REF"
                cosign attest --yes --key /run/cosign-key/cosign.key --type cyclonedx --predicate sbom.cdx.json $OFFLINE "$IMAGE_REF"
                # Prove what was just stored: both checks use only the PUBLIC key.
                cosign verify --key /run/cosign-key/cosign.pub --insecure-ignore-tlog=true "$IMAGE_REF"
                cosign verify-attestation --key /run/cosign-key/cosign.pub --type cyclonedx --insecure-ignore-tlog=true "$IMAGE_REF" > /dev/null
                echo "SIGNED and verified: $IMAGE_REF"
              '''
            } else {
              echo 'SKIPPED: no Secret ci/cosign-key, so the image is not signed. See scripts/seal-cosign-key.sh in mnmsw-k8s.'
            }
          }
        }
      }
    }

    // Starts the delivery job and does NOT wait for it: that job spends hours waiting for people (two pull requests and an
    // approval), and this one should not hold an executor for it. The delivery job checks the signature itself, so an image
    // this run did not sign (no key yet) is refused there, whoever starts it.
    stage('Hand over to delivery') {
      when { expression { reaches('deliver') && env.IMAGE_REF } }
      steps {
        build job: 'mnmsw-sample-app-deliver', wait: false, parameters: [
          string(name: 'IMAGE_REF', value: env.IMAGE_REF),
          string(name: 'IMAGE_TAG', value: env.IMAGE_TAG),
        ]
      }
    }
  }
}
