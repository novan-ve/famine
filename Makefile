NAME = Famine

SRC_DIR = src
OBJ_DIR = obj

SRC = famine.s

OBJ := $(SRC:%.s=./$(OBJ_DIR)/%.o)
SRC := $(SRC:%=./$(SRC_DIR)/%)

all: $(NAME)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.s | $(OBJ_DIR)
	nasm -f elf64 $< -o $@

$(NAME): $(OBJ)
	ld -o $@ $^

$(OBJ_DIR):
	mkdir -p $@

clean:
	$(RM) $(OBJ)

fclean:
	$(RM) $(OBJ) $(NAME) 

re: fclean
	$(MAKE)
