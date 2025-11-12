#include <openfhe.h>
#include <iostream>

using namespace lbcrypto;

#define DEBUG 1

void customCircuit1(){

    // 2. Set CryptoContext parameters
    CCParams<CryptoContextCKKSRNS> params;

    params.SetMultiplicativeDepth(7); 
    params.SetScalingModSize(59); 
    params.SetFirstModSize(60); 
    params.SetRingDim(32768); 
    params.SetBatchSize(4);
    params.SetSecurityLevel(SecurityLevel::HEStd_128_classic); 
    params.SetScalingTechnique(FIXEDAUTO); 


    // generate crypto context
    auto cc = GenCryptoContext(params);
    
    // enabling crypto cababilities of the cryptoContext 
    cc->Enable(PKE); 
    cc->Enable(KEYSWITCH); 
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE); // needed for rotations 

    // 3. Key Generation
    KeyPair<DCRTPoly> keys = cc->KeyGen();

    // 4. creates a relinearization key to return the multiplication result to a ciphertext of size 2
    cc->EvalMultKeyGen(keys.secretKey);

    // generates rotation key that allo roation by 1 and 2 slots
    // second parameter is an indexList (list of rotation indices) --> list of rotations supp
    cc->EvalRotateKeyGen(keys.secretKey, {3}); 

    std::cout << "CryptoContext generated successfully!" << std::endl;

    std::vector<double> inputVector = {1, 2, 3, 4};
    Plaintext plainInputVector = cc->MakeCKKSPackedPlaintext(inputVector);


    // Encryption c= EncP(pk, m)
    Ciphertext<DCRTPoly> encInputVector = cc->Encrypt(keys.publicKey, plainInputVector);


    // Perfom the following circuit f(x) = a*x^2 + (5/3)*x + rot(x,3)
    Ciphertext<DCRTPoly> firstTerm = cc->EvalMult(encInputVector, encInputVector);

    #if DEBUG
        Plaintext plainFirstTerm;
        cc->Decrypt(keys.secretKey, firstTerm, &plainFirstTerm);
        plainFirstTerm->SetLength(inputVector.size());
        std::cout << "\nDecrypted first term (x^2): " << plainFirstTerm << std::endl;
    #endif

    firstTerm = cc->EvalMult(firstTerm, 2.0); // a=2 

    #if DEBUG 
        Plaintext plainFirstTermScaled;
        cc->Decrypt(keys.secretKey, firstTerm, &plainFirstTermScaled);
        plainFirstTermScaled->SetLength(inputVector.size());
        std::cout << "\nDecrypted first term scaled (2*x^2): " << plainFirstTermScaled << std::endl;
    #endif

    Ciphertext<DCRTPoly> secondTerm = cc->EvalMult(encInputVector, 5.0/3.0);

    #if DEBUG 
        Plaintext plainSecondTerm;
        cc->Decrypt(keys.secretKey, secondTerm, &plainSecondTerm);
        plainSecondTerm->SetLength(inputVector.size());
        std::cout << "\nDecrypted second term ((5/3)*x): " << plainSecondTerm << std::endl;

    #endif

    Ciphertext<DCRTPoly> thirdTerm = cc->EvalRotate(encInputVector, 3);

    #if DEBUG 
        Plaintext plainThirdTerm;
        cc->Decrypt(keys.secretKey, thirdTerm, &plainThirdTerm);
        plainThirdTerm->SetLength(inputVector.size());
        std::cout << "\nDecrypted third term (rot(x,3)): " << plainThirdTerm << std::endl;

    #endif

    // term1 + term2
    Ciphertext<DCRTPoly> Buffer1 = cc->EvalAdd(firstTerm, secondTerm);

    #if DEBUG 
        Plaintext plainBuffer1;
        cc->Decrypt(keys.secretKey, Buffer1, &plainBuffer1);
        plainBuffer1->SetLength(inputVector.size());
        std::cout << "\nDecrypted Buffer1 (firstTerm + secondTerm): " << plainBuffer1 << std::endl;
    #endif

    Ciphertext<DCRTPoly> finalResult = cc->EvalAdd(Buffer1, thirdTerm);


    // Decrypt the final result
    Plaintext plainResult;
    cc->Decrypt(keys.secretKey, finalResult, &plainResult);
    plainResult->SetLength(4);
    std::cout << "\nDecrypted f(x): " << plainResult << std::endl;

    // catch2 frame

    std::vector<double> expectedResult = {7.6666667, 12.333333, 25, 41.666667};
    std::vector<double> extractedResultsValues = plainResult->GetRealPackedValue();;
    REQUIRE(extractedResultsValues == expectedResult);


}

int main() {

    customCircuit1();

    return 0; 
} 