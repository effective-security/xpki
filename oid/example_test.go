package oid_test

import (
	"encoding/asn1"
	"encoding/hex"
	"fmt"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/oid"
)

func ExampleDecodeExtension() {
	// the TN Authorization List of a STIR/SHAKEN certificate
	der, _ := hex.DecodeString("3008a006160439363948")

	value, err := oid.DecodeExtension(oid.ExtensionTNAuthList, der)
	if err != nil {
		fmt.Println(err)
		return
	}
	if list, ok := value.(*oid.TNAuthList); ok {
		fmt.Println("SPC:", (*list)[0].SPC)
	}

	// an extension without a Go type
	_, err = oid.DecodeExtension(asn1.ObjectIdentifier{1, 2, 3, 4}, der)
	fmt.Println(errors.Is(err, oid.ErrNotRegistered))

	// Output:
	// SPC: 969H
	// true
}

func ExampleExtensionValue() {
	list := oid.TNAuthList{
		{SPC: "969H"},
	}
	der, err := list.MarshalDER()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(hex.EncodeToString(der))

	// Output:
	// 3008a006160439363948
}

func ExampleRegisterExtension() {
	deviceClass := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	err := oid.RegisterExtension(oid.ExtensionInfo{
		ID:   deviceClass,
		Name: "Device Class",
		New: func() oid.ExtensionValue {
			return new(oid.IA5String)
		},
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	id, _ := oid.Parse("device_class")
	fmt.Println(id, oid.Name(id))

	value, err := oid.DecodeExtension(id, []byte{0x16, 0x02, 'A', '1'})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(*value.(*oid.IA5String))

	// Output:
	// 1.3.6.1.4.1.99999.1 Device Class
	// A1
}

func ExampleLookup() {
	for _, name := range []string{"Subject Alt Name", "subjectAltName", "subject_alt_name"} {
		id, _ := oid.Lookup(name)
		fmt.Println(id)
	}

	// Output:
	// 2.5.29.17
	// 2.5.29.17
	// 2.5.29.17
}
