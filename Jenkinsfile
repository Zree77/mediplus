pipeline {
    agent any

    environment {
        AWS_REGION     = 'ap-south-1'
        AWS_ACCOUNT_ID = '658469473117'
        ECR_REPOSITORY = 'mediplus'
        ECR_REGISTRY   = '658469473117.dkr.ecr.ap-south-1.amazonaws.com'
        IMAGE_NAME     = '658469473117.dkr.ecr.ap-south-1.amazonaws.com/mediplus'
        EKS_CLUSTER    = 'complaintbox-eks'
        IMAGE_TAG      = "build-${BUILD_NUMBER}"
        IMAGE_URI      = "${IMAGE_NAME}:build-${BUILD_NUMBER}"
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Semgrep SAST') {
            steps {
                sh '''
                    docker run --rm \
                        -v "$WORKSPACE:/src" \
                        -w /src \
                        semgrep/semgrep \
                        semgrep scan \
                        --config auto \
                        --json \
                        --output semgrep-report.json \
                        .
                '''
            }
        }

        stage('Trivy Filesystem and Dependency Scan') {
            steps {
                sh '''
                    docker run --rm \
                        -v "$WORKSPACE:/work" \
                        -w /work \
                        aquasec/trivy:latest \
                        fs \
                        --scanners vuln,misconfig,secret \
                        --format json \
                        --output trivy-fs-report.json \
                        --exit-code 0 \
                        .
                '''
            }
        }

        stage('Docker Build') {
            steps {
                sh '''
                    docker build -t "$IMAGE_URI" .
                    docker tag "$IMAGE_URI" "$IMAGE_NAME:latest"
                '''
            }
        }

        stage('Trivy Image Scan') {
            steps {
                sh '''
                    docker run --rm \
                        -v /var/run/docker.sock:/var/run/docker.sock \
                        -v "$WORKSPACE:/work" \
                        -w /work \
                        aquasec/trivy:latest \
                        image \
                        --format json \
                        --output trivy-image-report.json \
                        --exit-code 0 \
                        "$IMAGE_URI"
                '''
            }
        }

        stage('Push Image to ECR') {
            steps {
                sh '''
                    aws ecr get-login-password \
                        --region "$AWS_REGION" \
                    | docker login \
                        --username AWS \
                        --password-stdin "$ECR_REGISTRY"

                    docker push "$IMAGE_URI"
                    docker push "$IMAGE_NAME:latest"
                '''
            }
        }

        stage('Configure EKS Access') {
            steps {
                sh '''
                    aws eks update-kubeconfig \
                        --region "$AWS_REGION" \
                        --name "$EKS_CLUSTER"

                    kubectl get nodes
                '''
            }
        }

        stage('Register Argo CD Application') {
            steps {
                sh '''
                    kubectl apply -f argocd/application.yaml
                '''
            }
        }

        stage('GitOps Image Update') {
            steps {
                withCredentials([
                    usernamePassword(
                        credentialsId: 'github-credentials',
                        usernameVariable: 'GIT_USERNAME',
                        passwordVariable: 'GIT_PASSWORD'
                    )
                ]) {
                    sh '''
                        set -e

                        sed -i -E \
                            "s#(image: .*amazonaws.com/mediplus:).*#\\1${IMAGE_TAG}#" \
                            k8s/deployment.yaml

                        git config user.name "Jenkins"
                        git config user.email "jenkins@example.com"

                        git add k8s/deployment.yaml

                        if ! git diff --cached --quiet; then
                            git commit -m "Update Mediplus image to ${IMAGE_TAG}"

                            cat > "$WORKSPACE/git-askpass.sh" <<'EOF'
#!/bin/sh
case "$1" in
    *Username*) echo "$GIT_USERNAME" ;;
    *Password*) echo "$GIT_PASSWORD" ;;
    *) exit 1 ;;
esac
EOF

                            chmod 700 "$WORKSPACE/git-askpass.sh"

                            export GIT_ASKPASS="$WORKSPACE/git-askpass.sh"
                            export GIT_TERMINAL_PROMPT=0

                            git push origin HEAD:main

                            rm -f "$WORKSPACE/git-askpass.sh"
                        fi
                    '''
                }
            }
        }

        stage('Wait for Argo CD Deployment') {
            steps {
                sh '''
                    echo "Waiting for Mediplus deployment..."

                    kubectl rollout status deployment/mediplus \
                        -n mediplus \
                        --timeout=300s

                    kubectl get pods -n mediplus
                    kubectl get svc -n mediplus
                '''
            }
        }

        stage('OWASP ZAP DAST') {
            steps {
                sh '''
                    set -e

                    kubectl rollout status deployment/mediplus \
                        -n mediplus \
                        --timeout=180s

                    kubectl wait \
                        --for=condition=Ready \
                        pod \
                        -l app=mediplus \
                        -n mediplus \
                        --timeout=120s

                    mkdir -p "$WORKSPACE/zap-reports"
                    chmod 777 "$WORKSPACE/zap-reports"

                    kubectl port-forward \
                        -n mediplus \
                        svc/mediplus-service \
                        8000:80 \
                        > /tmp/mediplus-port-forward.log 2>&1 &

                    PORT_FORWARD_PID=$!
                    trap 'kill $PORT_FORWARD_PID 2>/dev/null || true' EXIT

                    APP_READY=0

                    for i in $(seq 1 30); do
                        if curl -fsS http://127.0.0.1:8000/index >/dev/null 2>&1; then
                            APP_READY=1
                            break
                        fi
                        sleep 2
                    done

                    if [ "$APP_READY" -ne 1 ]; then
                        cat /tmp/mediplus-port-forward.log
                        exit 1
                    fi

                    set +e

                    docker run --rm \
                        --network host \
                        -v "$WORKSPACE/zap-reports:/zap/wrk:rw" \
                        ghcr.io/zaproxy/zaproxy:stable \
                        zap-baseline.py \
                        -t http://127.0.0.1:8000/index \
                        -I \
                        -r zap-report.html \
                        -J zap-report.json \
                        -w zap-report.md

                    ZAP_EXIT=$?

                    set -e

                    test -f "$WORKSPACE/zap-reports/zap-report.html"

                    exit "$ZAP_EXIT"
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: '''
                semgrep-report.json,
                trivy-fs-report.json,
                trivy-image-report.json,
                zap-reports/*
            ''',
            allowEmptyArchive: true

            echo 'Mediplus security reports archived.'
        }

        success {
            echo 'Mediplus DevSecOps pipeline completed successfully.'
        }

        failure {
            echo 'Mediplus pipeline failed. Check the failed stage and console output.'
        }
    }
}