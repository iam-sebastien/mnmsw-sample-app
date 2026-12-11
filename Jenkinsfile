// CI/CD pipeline of mnmsw-sample-app, run by the in-cluster Jenkins as the job `mnmsw-sample-app` (defined as code in
// platform/jenkins/values.yaml of https://github.com/iam-sebastien/mnmsw-k8s). It is step 2 of the DevSecOps pipeline
// in that repository's docs/roadmap.md:
//
//   Test        unit tests with coverage                         python image          (small)
//   Build       build the Dockerfile and push it to Nexus        Kaniko                (25 MB)
//   Scan        Trivy on the pushed image, and its SBOM          Trivy                 (big)
//   Sign        Cosign signs the image, attests the SBOM, and    Cosign                (small)
//               checks both again
//
// Still to come (own pull requests): Gitleaks, SonarQube and Trivy on this source tree; deploy to staging;
// OWASP ZAP; approval and promotion through Argo CD.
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
  def order = ['test': 1, 'build': 2, 'scan': 3, 'sign': 4]
  return order[params.UP_TO ?: 'test'] >= order[stageName]
}

pipeline {
  agent none

  parameters {
    choice(name: 'UP_TO', choices: ['test', 'build', 'scan', 'sign'],
           description: 'The last stage to run. Each stage after test starts a pod with its own tool image: run them one at a time the first time, with the control plane calm in between.')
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
  }
}
