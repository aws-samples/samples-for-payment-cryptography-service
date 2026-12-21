# AWS Payment Cryptography Physical Key Exchange

The cloud formation stack template creates the necessary resources needed to perform a physical key exchange with AWS Payment Cryptography.

A physical key exchange runs in one of two directions, selected by the `Direction` parameter:

* **Import** - printed key components are shipped to AWS key custodians and imported into AWS Payment Cryptography. The origin of the paper key components is typically your partner's systems.
* **Export** - a key that already exists in AWS Payment Cryptography is printed as components and sent to the recipient you specify to AWS.

For more details on the key exchange process, see the [Physical Key Exchange user guide](https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-physicalkeyexchange.html).

The resources the template creates depend on the direction.

## Import

### Process

1. **Initiation** - you raise a support ticket or work with your account manager to request the exchange, stating how many paper key components you will send. Import accepts either two or three. This is not a stack parameter; you tell AWS Payment Cryptography directly.
2. **Setup** - you deploy this template with `Direction: Import`. It creates the ECC P521 key pair, the bucket and its policy, and writes the public key certificate, the signing root CA and your key attributes into the bucket.
3. **Share the bucket name** - you give AWS Payment Cryptography the bucket name, which is where it reads those inputs from.
4. **Shipping** - AWS Payment Cryptography gives you shipping details for the secure facility. You or your partner ships the paper key components to the AWS key custodians.
5. **Component receipt** - the custodians acknowledge each component separately as it arrives.
6. **Key ceremony** - the custodians run the ceremony on an offline HSM and upload the resulting TR-31 key block, wrapped under an ECDH-derived AES-256 key, to your bucket along with the offline HSM's ECC public certificate and its signing certificate.
7. **Completion** - AWS Payment Cryptography confirms the ceremony is done, and you import the wrapped key block against the key pair from step 2 using [Import keys using asymmetric techniques (ECDH)](https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-import.html#keys-import-ecdh).

### Resources

The template creates the following resources :
* S3 bucket for key exchange input and output - The inputs required for the key exchange and outputs from the key exchange will be shared using this bucket.
* ECC Key Pair in Payment Cryptography - This key pair will be used in the key exchange process using ECDH.
* Inputs Uploader lambda - This lambda will call the API GetPublicKeyCertificate for the key pair generated and uploads the PublicKeyCertificate and CertificateChain along with the KeyAttributes for the transport key into the S3 bucket shared with the Payment Cryptography service.

The template takes in the following parameters :
* Direction - `Import`.
* BucketSuffix - The S3 bucket is required to be created with the prefix 'apc-physical-key-exchange'. You can add a random suffix to differentiate multiple buckets.
* KeyAlgorithm - KeyAlgorithm for the key to be transported. Only TDES and AES keys are supported for the exchange.
* KeyUsage - KeyUsage for the key to be transported. Only Base Derivation Key and Key Encryption Key are supported for the exchange.
* Exportable - Indicate whether the transport key should be exportable from the service or not.
* KeyModesOfUse - Key modes of use for the transport key. This should be valid for the KeyUsage selected for the transport key.

See `stack-parameters-import.json` for an example.

## Export

### Process

1. **Initiation** - you raise a support ticket or work with your account manager to request the exchange, naming the recipient the components go to and their shipping details.
2. **Setup** - you deploy this template with `Direction: Export`. It creates only the bucket and its policy, which grants AWS Payment Cryptography access while it is acting on the key named in `ExportKeyARN`.
3. **Share the bucket name** - you give AWS Payment Cryptography the bucket name and the key ARN.
4. **Template delivery** - AWS Payment Cryptography generates a key-agreement key pair for this request and writes a second CloudFormation template into your bucket.
5. **Export** - you deploy that template. It creates your own ECC key pair, exports your key under ECDH against the AWS Payment Cryptography public key in the template, and writes the wrapped key block and your public key certificate back to the same bucket.
6. **Completion** - you confirm the export is in the bucket. AWS Payment Cryptography reads it back, and the key ceremony prints the key as two components and sends them to the recipient from step 1.

### Resources

The template creates only the S3 bucket and its policy.

The template takes in the following parameters :
* Direction - `Export`.
* BucketSuffix - as above.
* ExportKeyARN - ARN of the AWS Payment Cryptography key you want printed as components. Returned as the `KeyARN` output so it can be quoted alongside the bucket name when you raise your request.

The Import-only parameters above are not used and may be omitted.

See `stack-parameters-export.json` for an example.

## Creating the stack

Create the cloudformation stack using the template file and stack parameters input.

```
aws cloudformation create-stack \
  --stack-name <STACK NAME> \
  --template-body file://physical-key-exchange-pre-requisites.yaml \
  --capabilities CAPABILITY_IAM \
  --region <REGION> \
  --parameters <STACK PARAMETERS INPUT FILE> 
```

## Deleting the stack

The bucket has versioning enabled, so deleting the stack fails while any object version remains in
it. Empty the bucket of all versions first:

```
aws s3api list-object-versions --bucket <BUCKET NAME> \
  --query '{Objects: Versions[].{Key:Key,VersionId:VersionId}}' > versions.json
aws s3api delete-objects --bucket <BUCKET NAME> --delete file://versions.json
```

If an object was ever deleted from the bucket without naming a version - from the console, or with
`aws s3 rm` - S3 left a delete marker in its place rather than removing it. Delete markers are
listed separately from versions and count as bucket contents, so they block deletion the same way.
Clear them with the same pair of commands against the `DeleteMarkers` list:

```
aws s3api list-object-versions --bucket <BUCKET NAME> \
  --query '{Objects: DeleteMarkers[].{Key:Key,VersionId:VersionId}}' > markers.json
aws s3api delete-objects --bucket <BUCKET NAME> --delete file://markers.json
```

With the bucket empty, delete the stack:

```
aws cloudformation delete-stack \
  --stack-name <STACK NAME> \
  --region <REGION>
```
