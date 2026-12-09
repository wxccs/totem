// Package notify shows desktop notifications for authenticator codes.
package notify

import (
	"errors"

	"github.com/egoist/mygo"
)

// ErrUnsupported reports a platform where desktop notifications are not
// available.
var ErrUnsupported = errors.New("notify: desktop notifications are not supported")

// Show displays a notification with an optional click handler.
func Show(title, body string, onClick func()) error {
	if !mygo.NotificationsSupported() {
		return ErrUnsupported
	}
	notification := mygo.NewNotification(mygo.NotificationOptions{
		ID:    "",
		Title: title,
		Body:  body,
	})
	if onClick != nil {
		notification.OnClick(onClick)
	}
	if err := notification.Show(); err != nil {
		return err
	}
	return nil
}
