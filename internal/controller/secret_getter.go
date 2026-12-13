package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// GetSecret implements registry.SecretGetter.
func (s *ClientSecretResolver) GetSecret(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
	if s == nil || s.Client == nil {
		return nil, nil
	}
	var secret corev1.Secret
	if err := s.Client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &secret); err != nil {
		return nil, err
	}
	return &secret, nil
}
