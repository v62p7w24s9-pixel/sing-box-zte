// SPDX-License-Identifier: MIT
package zxsec

import "reflect"

func reflectValueElem(v any) reflect.Value {
	return reflect.ValueOf(v).Elem()
}

func reflectNew(elem reflect.Value) reflect.Value {
	cp := reflect.New(elem.Type())
	cp.Elem().Set(elem)
	return cp
}
