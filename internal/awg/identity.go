package awg

// Identity — постоянная "личность" сервера: ключ и параметры маскировки.
type Identity struct {
	PrivateKey  Key
	Obfuscation Obfuscation
}

// GenerateIdentity создаёт новую личность сервера.
func GenerateIdentity() (Identity, error) {
	pk, err := GeneratePrivateKey()
	if err != nil {
		return Identity{}, err
	}
	obf, err := GenerateObfuscation()
	if err != nil {
		return Identity{}, err
	}
	return Identity{PrivateKey: pk, Obfuscation: obf}, nil
}
