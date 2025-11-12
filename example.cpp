#include <openfhe.h>
#include <iostream>

using namespace lbcrypto;


// using this simple real number example to understand this example https://github.com/openfheorg/openfhe-development/blob/main/src/pke/examples/simple-real-numbers.cpp 

void exampleCKKS() {

    // 1. clear all previous contexts from memory (this is not used in most examples)
    //CryptoContextFactory<DCRTPoly>::RelenanoaseAllContexts();
    
    // 2. Set CryptoContext parameters
    CCParams<CryptoContextCKKSRNS> params;

    params.SetMultiplicativeDepth(3); // maximum possible depth given a multiplication & not the total number of mults supported by scheme
    params.SetScalingModSize(59); // determines the bit length of the scaling factor but not the scaling factor itself; chosen based on the precision required and the reminaing parameters like multiplictive depth
    params.SetFirstModSize(60); // sets bit length of the first prime q_{0} in the modulus chain; determines the noise and scaling of the first level. 
    params.SetRingDim(32768); // sets N which is the degree of the polynomial ring; 2^15 = 32768
    params.SetSecurityLevel(SecurityLevel::HEStd_128_classic); // You have 4 options to chose from based on FHE standards: HEStd_128_classic, HEStd_192_classic, HEStd_256_classic, and HEStd_NotSet (the user has to set it here)
    params.SetScalingTechnique(FIXEDAUTO); // rescalling is automatically done before homomorphic multiplication


    // generate crypto context
    auto cc = GenCryptoContext(params);
    
    // enabling crypto cababilities of the cryptoContext 
    cc->Enable(PKE); // PKE: key generation, encryption, decryption
    cc->Enable(KEYSWITCH); // Allows ciphertext encrypted under one key to be transformed to ciphertext encrypted under another key without decryption; rotation keys and rescalling after multiplication 
    cc->Enable(LEVELEDSHE); // enables basic homomorphic operations on cihpher texts; supports a fixed number of multiplications withput bootstrapping 
    cc->Enable(ADVANCEDSHE); // enables basic homomorphic operations like rotations, conjugation, inner product and summations accross slots

    // 3. Key Generation
    KeyPair<DCRTPoly> keys = cc->KeyGen();
    //std::cout << "generated keys: " << keys.publicKey << " " << keys.secretKey << std::endl;

    // 4. creates a relinearization key to return the multiplication result to a ciphertext of size 2
    cc->EvalMultKeyGen(keys.secretKey);

    // generates rotation key that allo roation by 1 and 2 slots 
    cc->EvalRotateKeyGen(keys.secretKey, {1, 2}); // do we rotate here? 

    std::cout << "CryptoContext generated successfully!" << std::endl;

    std::vector<double> inputVector = {0.1, 0.2, 0.3, 0.4, 0.5};
    Plaintext plainInputVector = cc->MakeCKKSPackedPlaintext(inputVector);


    // Encryption c= EncP(pk, m)
    Ciphertext<DCRTPoly> encInputVector = cc->Encrypt(keys.publicKey, plainInputVector);


    // PHASE 2: Homomorphic Operations


    // Homomorphic Multiplication 
    Ciphertext<DCRTPoly> encSquaredVector = cc->EvalMult(encInputVector, encInputVector);

    // Eiman added these things here
    // Homomorphic Addition 
    Ciphertext<DCRTPoly> encAddition = cc->EvalAdd(encInputVector, encInputVector);

    // Homomorphic Subtraction 
     Ciphertext<DCRTPoly> encSubtraction = cc->EvalSub(encInputVector, encInputVector);

    // Homomorphic Scalar Multiplication
     Ciphertext<DCRTPoly> encScalarMult = cc->EvalMult(encInputVector, 5.0);

     // Homorphic rotation (shifts left by 1 slot; but 1 doesn't wrap around)
    Ciphertext<DCRTPoly> encRotatedVector1 = cc->EvalRotate(encInputVector, 1);
    

    Plaintext plainResult;
    // decryption m = Dec(sk, c)
    cc->Decrypt(keys.secretKey, encSquaredVector, &plainResult);
    plainResult->SetLength(inputVector.size());
    std::cout << "\nDecrypted squared vector: " << plainResult << std::endl;

    // Eiman Added these things for homomorphic operations she tried 
    Plaintext plainResultAddition;
    cc->Decrypt(keys.secretKey, encAddition, &plainResultAddition);
    plainResultAddition->SetLength(inputVector.size());
    std::cout << "\nDecrypted Addition Vector: " << plainResultAddition << std::endl;

    // there could be an error here because subtraction of same vectors should give zero vector
    Plaintext plainResulSubtraction;
    cc->Decrypt(keys.secretKey, encSubtraction, &plainResulSubtraction);
    plainResulSubtraction->SetLength(inputVector.size());
    std::cout << "\nDecrypted Subtraction Vector: " << plainResulSubtraction << std::endl;

    Plaintext plainResulScalarMult;
    cc->Decrypt(keys.secretKey, encScalarMult, &plainResulScalarMult);
    plainResulScalarMult->SetLength(inputVector.size());
    std::cout << "\nDecrypted Scalar Multiplication Vector: " << plainResulScalarMult << std::endl;

    Plaintext plainResultRotated1;
    cc->Decrypt(keys.secretKey, encRotatedVector1, &plainResultRotated1);
    plainResultRotated1->SetLength(inputVector.size());
    std::cout << "\nDecrypted Rotated Vector (1 slot) " << plainResultRotated1 << std::endl;
    
}


int main() {

    exampleCKKS();

    return 0; 
} 