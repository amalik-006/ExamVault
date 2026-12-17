from app.integrity import Question

TOPICS = ("osmosis mitosis enzymes ribosome glycolysis photosynthesis diffusion homeostasis genetics ecology "
          "evolution immunity hormones neurons respiration digestion excretion circulation reproduction taxonomy "
          "membranes proteins lipids vitamins minerals bacteria viruses fungi algae tissues").split()


def make_bank(n=20):
    return [Question(f"Q{i}",
                     f"Explain the role of {TOPICS[i]} in living organisms and select the single best statement about it.",
                     (f"first choice about {TOPICS[i]}", "second choice relating to cells",
                      "third choice on energy flow", "fourth choice on genes"), i % 4) for i in range(n)]
