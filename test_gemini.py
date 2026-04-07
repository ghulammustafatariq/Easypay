import google.generativeai as genai

print("--- TESTING GEMINI API ---")

# 1. Put your actual API key here just for this test
API_KEY = "AIzaSyAJlTg82SA5SS6UgqMprwAE061dLYK_ByI" 
genai.configure(api_key=API_KEY)

try:
    # 2. Load the lightning-fast Flash model
    model = genai.GenerativeModel("gemini-2.5-flash")
    
    # 3. Send a simple test prompt
    print("Connecting to Google servers...")
    response = model.generate_content("Hello! Give me a one-line joke about Python programming.")
    
    # 4. Print the result!
    print("\n✅ SUCCESS! Gemini says:")
    print(response.text)

except Exception as e:
    print("\n❌ FAILED. The error is:")
    print(e)