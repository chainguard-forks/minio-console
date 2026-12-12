// This file is part of MinIO Console Server
// Copyright (c) 2021 MinIO, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//go:build windows

package main

import (
	"errors"
	"syscall"
)

// errorInvalidName is ERROR_INVALID_NAME, which Windows returns for a name
// that no file can have, such as one with a double quote in it.
const errorInvalidName = syscall.Errno(123)

// nameCannotBe reports whether err says that no file can have the name it
// was given.
func nameCannotBe(err error) bool {
	return errors.Is(err, errorInvalidName)
}
